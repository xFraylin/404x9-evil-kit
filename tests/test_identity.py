"""Unit tests for modules.identity_audit — AD / Entra ID / hybrid identity audit.
All data fictitious. Run from project root:  py -3 -m unittest -v
"""

import unittest

from modules import identity_audit as idn

NORMALIZED = {
    'source': 'hybrid', 'tenant': 'contoso.onmicrosoft.com',
    'users': [
        {'upn': 'ceo@contoso.com', 'isPrivileged': True, 'mfaRegistered': False,
         'userType': 'member', 'enabled': True},
        {'upn': 'guest_ext@partner.com', 'isPrivileged': True, 'userType': 'guest',
         'mfaRegistered': True, 'enabled': True},
        {'upn': 'old.user@contoso.com', 'mfaRegistered': True, 'userType': 'member',
         'enabled': True, 'lastSignIn': '2026-01-01T00:00:00Z'},
    ],
    'roles': [{'name': 'Global Administrator', 'privileged': True,
               'members': ['a', 'b', 'c', 'd', 'e', 'f']}],
    'caPolicies': [{'name': 'baseline', 'state': 'reportOnly',
                    'requiresMfa': True, 'targetsAdmins': True}],
    'appRegistrations': [{'displayName': 'LegacyConnector', 'multiTenant': True,
                          'graphAppRoles': ['RoleManagement.ReadWrite.Directory'],
                          'credentials': [{'daysToExpiry': 400}]}],
    'pimAssignments': [{'principal': 'ceo@contoso.com', 'role': 'Global Administrator',
                        'assignmentType': 'permanent', 'privileged': True}],
    'signInLogs': [{'user': 'svc@contoso.com', 'legacyAuth': True}],
    'secureScore': {'current': 30, 'max': 100},
    'adUsers': [{'sam': 'svc_sql', 'preauthNotReq': True, 'adminCount': 1,
                 'spns': ['MSSQL/sql01'], 'unconstrainedDelegation': False}],
    'adMeta': {'krbtgtPwdAgeDays': 400, 'machineAccountQuota': 10},
}


class TestEngine(unittest.TestCase):
    def setUp(self):
        self.rep = idn.run_identity_audit(NORMALIZED)
        self.ids = {f['id'] for f in self.rep['findings']}

    def test_entra_findings(self):
        for fid in ('idn-admin-no-mfa', 'idn-guest-privileged',
                    'idn-too-many-global-admins', 'idn-no-ca-enabled',
                    'idn-app-risky-graph-perms', 'idn-standing-privileged',
                    'idn-legacy-auth-observed', 'idn-low-secure-score'):
            self.assertIn(fid, self.ids, fid)

    def test_ad_findings(self):
        for fid in ('ad-asrep-roastable', 'ad-kerberoastable-admin',
                    'ad-krbtgt-old', 'ad-machine-account-quota'):
            self.assertIn(fid, self.ids, fid)

    def test_scopes_and_score(self):
        self.assertIn('entra', self.rep['by_scope'])
        self.assertIn('ad', self.rep['by_scope'])
        self.assertLess(self.rep['score'], 100)

    def test_every_finding_has_remediation(self):
        for f in self.rep['findings']:
            self.assertTrue(f['remediation'])
            self.assertIn(f['severity'], idn.SEVERITY_ORDER)

    def test_clean_dataset_scores_100(self):
        clean = idn.run_identity_audit({'source': 'entra',
            'users': [{'upn': 'ok@x.com', 'mfaRegistered': True, 'userType': 'member',
                       'isPrivileged': False, 'enabled': True}]})
        self.assertEqual(clean['score'], 100)
        self.assertEqual(clean['summary']['total'], 0)


class TestImporters(unittest.TestCase):
    def test_csv_users(self):
        csv_text = ("upn,isPrivileged,mfaRegistered,userType\n"
                    "ceo@x.com,true,false,member\n")
        ds = idn.load_csv(csv_text, 'users')
        self.assertEqual(len(ds['users']), 1)
        rep = idn.run_identity_audit(ds)
        self.assertIn('idn-admin-no-mfa', {f['id'] for f in rep['findings']})

    def test_csv_adusers(self):
        csv_text = "sam,preauthNotReq,adminCount,spns\nsvc,true,1,MSSQL/x;HTTP/y\n"
        ds = idn.load_csv(csv_text, 'adUsers')
        self.assertEqual(ds['adUsers'][0]['spns'], ['MSSQL/x', 'HTTP/y'])

    def test_normalize_graph(self):
        bundle = {
            'users': {'value': [{'userPrincipalName': 'u@x.com',
                                 'accountEnabled': True, 'userType': 'Member'}]},
            'mfaRegistration': {'value': [{'userPrincipalName': 'u@x.com',
                                           'isMfaRegistered': False}]},
            'conditionalAccess': {'value': []},
        }
        ds = idn.normalize_graph(bundle)
        self.assertEqual(ds['users'][0]['mfaRegistered'], False)
        rep = idn.run_identity_audit(ds)
        ids = {f['id'] for f in rep['findings']}
        self.assertIn('idn-user-no-mfa', ids)
        self.assertIn('idn-no-ca-enabled', ids)

    def test_load_json_detects_graph(self):
        ds = idn.load_json('{"applications":{"value":[]}}')
        self.assertIn('source', ds)


class TestReport(unittest.TestCase):
    def test_html_escapes(self):
        rep = {'findings': [{'id': 'x', 'title': '<script>x</script>',
                             'severity': 'high', 'scope': 'entra', 'category': 'c',
                             'affected': ['<b>a</b>'], 'remediation': 'r',
                             'frameworks': [], 'evidence': []}],
               'summary': {'high': 1}, 'by_scope': {'entra': 1}, 'score': 80,
               'source': 'entra'}
        html = idn.render_identity_html(rep, generated='2026-01-01')
        self.assertTrue(html.lstrip().startswith('<!DOCTYPE html>'))
        self.assertNotIn('<script>x</script>', html)
        self.assertIn('&lt;script&gt;', html)


if __name__ == '__main__':
    unittest.main()

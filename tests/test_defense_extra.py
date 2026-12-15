"""Tests for the newer DEFENSE pieces: Entra ID Protection / consent / hybrid
rules, report diffing, and the capability matrix. Fictitious data only."""

import unittest

from modules import identity_audit as idn
from modules import audit_panel as audit
from modules import audit_capabilities as caps


class TestIdentityExtraRules(unittest.TestCase):
    def test_id_protection_consent_hybrid(self):
        data = {
            'source': 'hybrid',
            'users': [{'upn': 'adm@x.com', 'isPrivileged': True, 'onPremSync': True,
                       'mfaRegistered': True, 'userType': 'member', 'enabled': True}],
            'riskyUsers': [{'upn': 'r@x.com', 'riskLevel': 'high'}],
            'riskySignIns': [{'upn': 'r@x.com', 'riskLevel': 'medium'}],
            'oauth2Grants': [{'clientApp': 'ShadyApp',
                              'scopes': 'Directory.ReadWrite.All',
                              'consentType': 'AllPrincipals'}],
        }
        ids = {f['id'] for f in idn.run_identity_audit(data)['findings']}
        self.assertIn('idn-risky-user', ids)
        self.assertIn('idn-risky-signin', ids)
        self.assertIn('idn-risky-oauth-consent', ids)
        self.assertIn('idn-hybrid-privileged-synced', ids)

    def test_identity_coverage(self):
        rep = idn.run_identity_audit({'users': [{'upn': 'a@x.com'}]})
        cov = {c['area']: c['status'] for c in rep['coverage']}
        self.assertEqual(cov['users'], 'evaluated')
        self.assertEqual(cov['pim'], 'not_evaluated')
        self.assertIn('pim', rep['not_evaluated'])
        self.assertIn('users', rep['evaluated'])

    def test_normalize_graph_risky_and_grants(self):
        bundle = {
            'riskyUsers': {'value': [{'userPrincipalName': 'r@x.com', 'riskLevel': 'high'}]},
            'oauth2PermissionGrants': {'value': [{'clientId': 'app1',
                'scope': 'Directory.ReadWrite.All', 'consentType': 'AllPrincipals'}]},
        }
        ds = idn.normalize_graph(bundle)
        ids = {f['id'] for f in idn.run_identity_audit(ds)['findings']}
        self.assertIn('idn-risky-user', ids)
        self.assertIn('idn-risky-oauth-consent', ids)


class TestDiffReports(unittest.TestCase):
    def test_diff(self):
        old = {'score': 60, 'findings': [
            {'id': 'a', 'title': 'A', 'severity': 'high', 'scope': 'entra'},
            {'id': 'b', 'title': 'B', 'severity': 'low', 'scope': 'ad'}]}
        new = {'score': 80, 'findings': [
            {'id': 'a', 'title': 'A', 'severity': 'high', 'scope': 'entra'},
            {'id': 'c', 'title': 'C', 'severity': 'medium', 'scope': 'entra'}]}
        d = audit.diff_reports(old, new)
        self.assertEqual(d['summary'], {'new': 1, 'resolved': 1, 'persistent': 1})
        self.assertEqual(d['score_delta'], 20)
        self.assertEqual(d['new_findings'][0]['id'], 'c')
        self.assertEqual(d['resolved_findings'][0]['id'], 'b')


class TestCapabilities(unittest.TestCase):
    def test_matrix_shape(self):
        m = caps.capability_matrix()
        self.assertTrue(m)
        for c in m:
            for k in ('area', 'title', 'offline', 'live', 'scope', 'license'):
                self.assertIn(k, c)


if __name__ == '__main__':
    unittest.main()

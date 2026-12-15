"""Unit tests for modules.m365_audit — Intune/Defender/Purview/Exchange/M365.
Fictitious data only."""

import unittest

from modules import m365_audit as m

DATA = {
    'source': 'm365',
    'intune': {'compliancePolicies': [], 'noncompliantDevices': 3},
    'defender': {'realTimeProtection': False, 'tamperProtection': False,
                 'edrBlockMode': False,
                 'asrRules': [{'id': 'block-office-child', 'mode': 'audit'}]},
    'purview': {'auditLogEnabled': False, 'dlpPolicies': [], 'retentionPolicies': []},
    'exchange': {'externalForwardingAllowed': True, 'basicAuthEnabled': True,
                 'mailboxAuditEnabled': False,
                 'dkim': [{'domain': 'contoso.com', 'enabled': False}]},
    'm365': {'securityDefaultsEnabled': False, 'legacyAuthBlocked': False,
             'unifiedAuditLog': False},
    'teams': {'externalAccessAllowed': True, 'allowFederatedUsers': True,
              'anonymousJoin': True, 'guestAccess': True},
    'sharepoint': {'externalSharing': 'anyone', 'defaultLinkType': 'anonymous',
                   'legacyAuth': True},
    'onedrive': {'externalSharing': 'anyone', 'syncUnmanaged': True},
    'mdo': {'safeLinks': False, 'safeAttachments': False, 'antiPhishing': False},
    'mcas': {'enabled': True, 'oauthAppPolicies': 0, 'anomalyPolicies': 0},
    'powerplatform': {'tenantIsolation': False, 'dlpPolicies': [],
                      'environments': [{'name': 'Default', 'dlp': False}]},
}


class TestM365(unittest.TestCase):
    def setUp(self):
        self.rep = m.run_m365_audit(DATA)
        self.ids = {f['id'] for f in self.rep['findings']}

    def test_findings_across_workloads(self):
        for fid in ('m365-intune-no-compliance', 'm365-intune-noncompliant',
                    'm365-defender-rtp-off', 'm365-defender-tamper-off',
                    'm365-defender-asr-not-block', 'm365-purview-audit-disabled',
                    'm365-purview-no-dlp', 'm365-exo-ext-forwarding',
                    'm365-exo-basic-auth', 'm365-exo-mbx-audit-off',
                    'm365-exo-dkim-missing', 'm365-no-baseline-protection',
                    'm365-unified-audit-off'):
            self.assertIn(fid, self.ids, fid)

    def test_new_workloads(self):
        for fid in ('m365-teams-anonymous-join', 'm365-teams-open-federation',
                    'm365-teams-guest-access', 'm365-spo-anyone-sharing',
                    'm365-spo-anon-default-link', 'm365-spo-legacy-auth',
                    'm365-odb-anyone-sharing', 'm365-odb-sync-unmanaged',
                    'm365-mdo-safelinks-off', 'm365-mdo-safeattach-off',
                    'm365-mdo-antiphish-off', 'm365-mcas-no-oauth-policies',
                    'm365-mcas-no-anomaly', 'm365-pp-no-dlp', 'm365-pp-no-isolation'):
            self.assertIn(fid, self.ids, fid)

    def test_cis_present(self):
        with_cis = [f for f in self.rep['findings'] if f.get('cis')]
        self.assertTrue(with_cis)
        self.assertTrue(all('CIS' in f['cis'] for f in with_cis))

    def test_coverage(self):
        cov = {c['area']: c['status'] for c in self.rep['coverage']}
        # every workload with data present is 'evaluated'
        for area in ('intune', 'teams', 'sharepoint', 'mdo', 'powerplatform'):
            self.assertEqual(cov[area], 'evaluated', area)
        self.assertEqual(self.rep['not_evaluated'], [])
        # a report with no data marks everything not_evaluated
        empty = m.run_m365_audit({})
        self.assertTrue(empty['not_evaluated'])
        self.assertEqual(empty['evaluated'], [])

    def test_scopes_and_licenses(self):
        self.assertIn('intune', self.rep['by_scope'])
        self.assertIn('exchange', self.rep['by_scope'])
        self.assertTrue(self.rep['licenses'])
        for f in self.rep['findings']:
            self.assertTrue(f.get('license'), f['id'])

    def test_score_and_empty(self):
        self.assertLess(self.rep['score'], 100)
        empty = m.run_m365_audit({})
        self.assertEqual(empty['score'], 100)
        self.assertEqual(empty['summary']['total'], 0)

    def test_absent_workload_no_findings(self):
        only_exo = m.run_m365_audit({'exchange': {'basicAuthEnabled': False,
                                                   'externalForwardingAllowed': False,
                                                   'mailboxAuditEnabled': True}})
        self.assertEqual(only_exo['summary']['total'], 0)

    def test_report_html(self):
        html = m.render_m365_html(self.rep, generated='2026-01-01')
        self.assertTrue(html.lstrip().startswith('<!DOCTYPE html>'))
        self.assertIn('MICROSOFT 365 POSTURE', html)


if __name__ == '__main__':
    unittest.main()

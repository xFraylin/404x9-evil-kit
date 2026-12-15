"""Unit tests for modules.audit_panel — defensive posture + inventory.

Fictitious lab data only. Run from project root:  py -3 -m unittest -v
"""

import unittest

from modules import netexec_panel as nx
from modules import audit_panel as audit

NXC_DC = """\
SMB 10.10.0.5 445 DC01 [*] Windows 10.0 Build 17763 x64 (name:DC01) (domain:lab.local) (signing:False) (SMBv1:True)
SMB 10.10.0.5 445 DC01 [+] lab.local\\admin:Summer2026! (Pwn3d!)
SMB 10.10.0.5 445 DC01 ADMIN$ READ,WRITE
"""

NXC_FS = """\
SMB 10.10.0.6 445 FS01 [*] Windows Server 2019 Build 17763 x64 (name:FS01) (domain:lab.local) (signing:True) (SMBv1:False)
SMB 10.10.0.6 445 FS01 Backups READ
"""

LDAP_ROAST = """\
LDAP 10.10.0.5 389 DC01 [+] lab.local\\svc_sql Found kerberoastable user svc_sql $krb5tgs$23$*svc_sql*
"""


class TestPosture(unittest.TestCase):
    def setUp(self):
        self.report = audit.build_posture(nx.parse_netexec_output(NXC_DC))
        self.ids = {f['id'] for f in self.report['findings']}

    def test_detects_signing_and_smbv1(self):
        self.assertIn('smb-signing-disabled', self.ids)
        self.assertIn('smbv1-enabled', self.ids)

    def test_detects_writable_share(self):
        self.assertIn('writable-share', self.ids)

    def test_detects_admin_access(self):
        self.assertIn('admin-access-obtained', self.ids)

    def test_findings_have_remediation_and_hosts(self):
        for f in self.report['findings']:
            self.assertTrue(f['remediation'])
            self.assertIn('severity', f)

    def test_score_drops_with_findings(self):
        self.assertLess(self.report['score'], 100)
        clean = audit.build_posture(nx.parse_netexec_output(
            "SMB 10.10.0.6 445 FS01 [*] x (name:FS01) (domain:lab.local) "
            "(signing:True) (SMBv1:False)"))
        self.assertEqual(clean['score'], 100)

    def test_kerberoast_detected(self):
        rep = audit.build_posture(nx.parse_netexec_output(LDAP_ROAST))
        self.assertIn('kerberoastable', {f['id'] for f in rep['findings']})

    def test_sorted_by_severity(self):
        sevs = [audit.SEVERITY_ORDER[f['severity']] for f in self.report['findings']]
        self.assertEqual(sevs, sorted(sevs))


class TestInventory(unittest.TestCase):
    def setUp(self):
        runs = [nx.parse_netexec_output(NXC_DC), nx.parse_netexec_output(NXC_FS),
                nx.parse_netexec_output(NXC_DC)]  # duplicate run → must dedup
        self.inv = audit.build_inventory(runs)

    def test_hosts_deduplicated(self):
        self.assertEqual(self.inv['summary']['hosts'], 2)
        ips = {h['ip'] for h in self.inv['hosts']}
        self.assertEqual(ips, {'10.10.0.5', '10.10.0.6'})

    def test_domains_collected(self):
        self.assertEqual(self.inv['domains'], ['lab.local'])

    def test_admin_credential_counted(self):
        self.assertEqual(self.inv['summary']['admin_credentials'], 1)

    def test_shares_merged(self):
        shares = {s['share'] for s in self.inv['shares']}
        self.assertEqual(shares, {'ADMIN$', 'Backups'})

    def test_empty_input(self):
        inv = audit.build_inventory([])
        self.assertEqual(inv['summary']['hosts'], 0)


class TestInventoryDiff(unittest.TestCase):
    def test_diff_detects_changes(self):
        old = audit.build_inventory([nx.parse_netexec_output(NXC_FS)])
        new = audit.build_inventory([nx.parse_netexec_output(NXC_DC),
                                     nx.parse_netexec_output(NXC_FS)])
        d = audit.diff_inventory(old, new)
        self.assertIn('10.10.0.5', d['new_hosts'])
        self.assertEqual(d['summary']['new_credentials'], 1)  # admin cred appears
        # Backups was READ in both sweeps → not newly writable; ADMIN$ is new+writable
        self.assertTrue(any(s['share'] == 'ADMIN$'
                            for s in d['shares_became_writable']))


class TestPostureReport(unittest.TestCase):
    def setUp(self):
        self.report = audit.build_posture(nx.parse_netexec_output(NXC_DC))
        self.html = audit.render_posture_html(self.report, generated='2026-01-01 00:00:00')

    def test_is_html_document(self):
        self.assertTrue(self.html.lstrip().startswith('<!DOCTYPE html>'))
        self.assertIn('</html>', self.html)

    def test_contains_findings_and_score(self):
        self.assertIn('DEFENSIVE POSTURE', self.html)
        self.assertIn(str(self.report['score']), self.html)
        self.assertIn('SMB signing disabled', self.html)

    def test_escapes_injected_values(self):
        malicious = {'findings': [{
            'id': 'x', 'title': '<script>alert(1)</script>', 'severity': 'high',
            'category': 'c', 'hosts': ['<b>h</b>'], 'evidence': [], 'remediation': 'r',
            'references': [],
        }], 'summary': {'high': 1}, 'score': 80}
        html = audit.render_posture_html(malicious)
        self.assertNotIn('<script>alert(1)</script>', html)
        self.assertIn('&lt;script&gt;', html)

    def test_empty_report_renders(self):
        html = audit.render_posture_html({'findings': [], 'summary': {}, 'score': 100})
        self.assertIn('No defensive findings', html)


if __name__ == '__main__':
    unittest.main()

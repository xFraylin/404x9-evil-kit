"""Unit tests for modules.nmap_audit and modules.graph_connect.
Fictitious data only. No network is performed."""

import unittest

from modules import nmap_audit
from modules import graph_connect

NMAP = """\
Nmap scan report for dc01.lab.local (10.10.0.5)
21/tcp   open  ftp     vsftpd 3.0 (Anonymous login allowed)
23/tcp   open  telnet
445/tcp  open  microsoft-ds
3389/tcp open  ms-wbt-server
| ssl-enum-ciphers: TLSv1.0 supported
"""


class TestNmapAudit(unittest.TestCase):
    def setUp(self):
        self.rep = nmap_audit.audit_nmap(NMAP)
        self.ids = {f['id'] for f in self.rep['findings']}

    def test_detects_risky_services(self):
        for fid in ('nmap-telnet', 'nmap-rdp', 'nmap-ftp', 'nmap-smb',
                    'nmap-ftp-anon', 'nmap-obsolete-tls'):
            self.assertIn(fid, self.ids, fid)

    def test_host_attached(self):
        telnet = next(f for f in self.rep['findings'] if f['id'] == 'nmap-telnet')
        self.assertIn('dc01.lab.local (10.10.0.5)', telnet['hosts'])

    def test_score_and_empty(self):
        self.assertLess(self.rep['score'], 100)
        empty = nmap_audit.audit_nmap('')
        self.assertEqual(empty['score'], 100)
        self.assertEqual(empty['summary']['total'], 0)


class TestGraphConnect(unittest.TestCase):
    def test_scopes_are_read_only(self):
        for s in graph_connect.READ_ONLY_SCOPES:
            self.assertNotIn('ReadWrite', s, s)
            self.assertTrue(s.endswith('.Read') or '.Read.' in s, s)

    def test_endpoints_match_normalizer_keys(self):
        # Keys fed to normalize_graph must be recognised resource names.
        known = {'users', 'directoryRoles', 'conditionalAccess', 'applications',
                 'servicePrincipals', 'devices', 'secureScores'}
        self.assertTrue(set(graph_connect.GRAPH_ENDPOINTS).issubset(known))

    def test_empty_token_rejected(self):
        with self.assertRaises(ValueError):
            graph_connect.fetch_bundle('')


if __name__ == '__main__':
    unittest.main()

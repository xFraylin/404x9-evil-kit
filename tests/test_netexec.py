"""Unit tests for modules.netexec_panel — command builder and output parser.

All data here is fictitious (RFC 5737 / lab addresses, fake creds).
Run from the project root:  py -3 -m unittest -v
"""

import unittest

from modules import netexec_panel as nx


class TestCommandBuilder(unittest.TestCase):
    def _argv(self, **data):
        data.setdefault('protocol', 'smb')
        data.setdefault('target', '10.10.0.5')
        _, argv = nx.build_netexec_command(data)
        return argv

    def test_target_required(self):
        with self.assertRaises(ValueError):
            nx.build_netexec_command({'protocol': 'smb', 'target': ''})

    def test_rid_brute_with_max_has_no_dangling_flag(self):
        argv = self._argv(actions=['rid-brute'], rid_max='5000')
        # Exactly one --rid-brute, immediately followed by its value.
        self.assertEqual(argv.count('--rid-brute'), 1)
        i = argv.index('--rid-brute')
        self.assertEqual(argv[i + 1], '5000')

    def test_rid_brute_without_max_is_bare_flag(self):
        argv = self._argv(actions=['rid-brute'])
        self.assertEqual(argv.count('--rid-brute'), 1)
        i = argv.index('--rid-brute')
        # Followed by end-of-list or an unrelated token, never a stray value.
        self.assertTrue(i == len(argv) - 1 or not argv[i + 1].isdigit())

    def test_exec_powershell_shared_helper(self):
        for proto in ('smb', 'winrm', 'mssql', 'wmi'):
            argv = self._argv(protocol=proto,
                              exec_type='powershell', exec_command='Get-Process')
            self.assertIn('-X', argv, proto)
            self.assertEqual(argv[argv.index('-X') + 1], 'Get-Process', proto)

    def test_exec_cmd_shared_helper(self):
        argv = self._argv(exec_type='cmd', exec_command='whoami')
        self.assertIn('-x', argv)
        self.assertEqual(argv[argv.index('-x') + 1], 'whoami')

    def test_no_exec_when_command_empty(self):
        argv = self._argv(exec_type='cmd', exec_command='')
        self.assertNotIn('-x', argv)

    def test_auth_password(self):
        argv = self._argv(username='svc', password='Lab2026!', domain='lab.local')
        self.assertIn('-u', argv)
        self.assertIn('svc', argv)
        self.assertIn('-d', argv)


NXC_SAMPLE = """\
SMB 10.10.0.5 445 DC01 [*] Windows 10.0 Build 17763 x64 (name:DC01) (domain:lab.local) (signing:False) (SMBv1:True)
SMB 10.10.0.5 445 DC01 [+] lab.local\\admin:Summer2026! (Pwn3d!)
SMB 10.10.0.5 445 DC01 [-] lab.local\\guest: STATUS_LOGON_FAILURE
SMB 10.10.0.5 445 DC01 ADMIN$ READ,WRITE
SMB 10.10.0.6 445 FS01 [*] Windows Server 2019 Build 17763 x64 (name:FS01) (domain:lab.local) (signing:True) (SMBv1:False)
SMB 10.10.0.6 445 FS01 Backups READ
"""


class TestParser(unittest.TestCase):
    def setUp(self):
        self.parsed = nx.parse_netexec_output(NXC_SAMPLE)

    def test_hosts_detected(self):
        self.assertEqual(self.parsed['summary']['hosts'], 2)

    def test_admin_credential(self):
        self.assertEqual(self.parsed['summary']['admin'], 1)
        creds = self.parsed['credentials']
        self.assertTrue(any(c['admin'] and 'admin' in c['identity'] for c in creds))

    def test_writable_share_indicator(self):
        labels = [i['label'] for i in self.parsed['indicators']]
        self.assertTrue(any('Writable share' in l for l in labels))

    def test_error_line(self):
        self.assertGreaterEqual(self.parsed['summary']['errors'], 1)


if __name__ == '__main__':
    unittest.main()

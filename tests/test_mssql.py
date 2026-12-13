"""Unit tests for modules.mssql_panel — query builder, validation, output parse.

All data is fictitious. Run from project root:  py -3 -m unittest -v
"""

import unittest

from modules import mssql_panel as ms


class TestValidation(unittest.TestCase):
    def test_valid_conn(self):
        ms.validate_conn({'host': 'sql01.lab.local', 'port': '1433', 'username': 'sa'})

    def test_bad_host_rejected(self):
        with self.assertRaises(ValueError):
            ms.validate_conn({'host': 'sql01; DROP', 'username': 'sa'})

    def test_bad_port_rejected(self):
        with self.assertRaises(ValueError):
            ms.validate_conn({'host': 'sql01', 'port': '99999', 'username': 'sa'})

    def test_missing_user_rejected(self):
        with self.assertRaises(ValueError):
            ms.validate_conn({'host': 'sql01', 'username': ''})


class TestQueryBuilder(unittest.TestCase):
    def test_static_query(self):
        self.assertEqual(ms.build_query('server_version'), ms.SQL['server_version'])

    def test_preview_quotes_identifiers(self):
        q = ms.build_query('preview', {'table': 'Users', 'schema': 'dbo', 'limit': 10})
        self.assertIn('SELECT TOP 10 *', q)
        self.assertIn('[dbo].[Users]', q)

    def test_preview_limit_clamped(self):
        q = ms.build_query('preview', {'table': 'T', 'limit': 999999})
        self.assertIn('SELECT TOP 5000 *', q)

    def test_injection_in_table_name_rejected(self):
        with self.assertRaises(ValueError):
            ms.build_query('preview', {'table': 'Users]; DROP TABLE x --'})

    def test_search_escapes_quotes(self):
        q = ms.build_query('search_table_name', {'search': "a'b"})
        self.assertIn("''", q)  # single quote doubled

    def test_unknown_action(self):
        with self.assertRaises(ValueError):
            ms.build_query('definitely_not_an_action')

    def test_is_dangerous(self):
        self.assertTrue(ms.is_dangerous('DROP TABLE Users;'))
        self.assertTrue(ms.is_dangerous('DELETE FROM Accounts'))
        self.assertFalse(ms.is_dangerous('SELECT * FROM Users'))


class TestPipeParser(unittest.TestCase):
    def test_parse_with_separator(self):
        raw = (
            "name | id\n"
            "---- | ----\n"
            "alice | 1\n"
            "bob | 2\n"
            "(2 rows affected)\n"
        )
        rows, headers = ms._parse_pipe_output(raw)
        self.assertEqual(headers, ['name', 'id'])
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]['name'], 'alice')

    def test_noise_lines_ignored(self):
        raw = "Changed database context to 'lab'.\nval\n----\n42\n"
        rows, headers = ms._parse_pipe_output(raw)
        self.assertEqual(headers, ['val'])
        self.assertEqual(rows[0]['val'], '42')


if __name__ == '__main__':
    unittest.main()

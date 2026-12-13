"""Tests for SARIF / OSCAL export and the fpdf2 PDF renderer. Fictitious data."""

import unittest

from modules import report_formats as rf

REPORT = {
    'score': 55,
    'summary': {'critical': 0, 'high': 2, 'medium': 1, 'low': 0, 'info': 0, 'total': 3},
    'coverage': [{'area': 'teams', 'status': 'not_evaluated', 'reason': 'sin datos'}],
    'findings': [
        {'id': 'm365-exo-basic-auth', 'title': 'Basic auth enabled', 'severity': 'high',
         'scope': 'exchange', 'category': 'authentication', 'remediation': 'Disable Basic auth.',
         'cis': 'CIS Microsoft 365 Foundations: block Basic auth', 'license': 'Exchange Online',
         'affected': ['contoso.com']},
        {'id': 'm365-mdo-safelinks-off', 'title': 'Safe Links off', 'severity': 'high',
         'scope': 'mdo', 'category': 'email-security', 'remediation': 'Enable Safe Links.',
         'cis': 'CIS: Safe Links', 'license': 'MDO', 'affected': []},
        {'id': 'x-low', 'title': 'Minor', 'severity': 'medium', 'scope': 'm365',
         'category': 'baseline', 'remediation': 'Fix.', 'affected': []},
    ],
}


class TestSarif(unittest.TestCase):
    def setUp(self):
        self.doc = rf.to_sarif(REPORT)

    def test_structure(self):
        self.assertEqual(self.doc['version'], '2.1.0')
        run = self.doc['runs'][0]
        self.assertEqual(run['tool']['driver']['name'], '404x9-evil-kit DEFENSE')
        self.assertEqual(len(run['results']), 3)
        self.assertEqual(len(run['tool']['driver']['rules']), 3)

    def test_levels_and_props(self):
        levels = {r['ruleId']: r['level'] for r in self.doc['runs'][0]['results']}
        self.assertEqual(levels['m365-exo-basic-auth'], 'error')   # high -> error
        self.assertEqual(levels['x-low'], 'warning')               # medium -> warning
        res0 = self.doc['runs'][0]['results'][0]
        self.assertEqual(res0['properties']['cis'], REPORT['findings'][0]['cis'])

    def test_dedup_rules(self):
        rep = {'findings': [REPORT['findings'][0], REPORT['findings'][0]]}
        self.assertEqual(len(rf.to_sarif(rep)['runs'][0]['tool']['driver']['rules']), 1)


class TestOscal(unittest.TestCase):
    def test_structure(self):
        doc = rf.to_oscal(REPORT, title='T')
        ar = doc['assessment-results']
        self.assertEqual(ar['metadata']['oscal-version'], '1.1.2')
        res = ar['results'][0]
        self.assertEqual(len(res['observations']), 3)
        self.assertEqual(len(res['findings']), 3)
        self.assertEqual(res['findings'][0]['target']['status']['state'], 'not-satisfied')


class TestPdf(unittest.TestCase):
    def test_real_pdf_bytes(self):
        from modules import pdf_export
        pdf = pdf_export.report_to_pdf('DEFENSE REPORT', REPORT, meta='2026-01-01')
        self.assertIsInstance(pdf, (bytes, bytearray))
        self.assertTrue(bytes(pdf).startswith(b'%PDF'))
        self.assertGreater(len(pdf), 800)

    def test_empty_report_pdf(self):
        from modules import pdf_export
        pdf = pdf_export.report_to_pdf('Empty', {'score': 100, 'findings': []})
        self.assertTrue(bytes(pdf).startswith(b'%PDF'))


if __name__ == '__main__':
    unittest.main()

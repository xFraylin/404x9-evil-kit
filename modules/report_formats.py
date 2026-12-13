"""
report_formats.py — Export audit findings to interoperable GRC formats:
SARIF 2.1.0 (static-analysis results interchange) and a simplified OSCAL
assessment-results document. Pure/stdlib, fully testable.
"""

from __future__ import annotations

import datetime
import uuid

# SARIF severity → level
_SARIF_LEVEL = {'critical': 'error', 'high': 'error', 'medium': 'warning',
                'low': 'note', 'info': 'note'}


def _now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def to_sarif(report: dict, tool_name: str = '404x9-evil-kit DEFENSE',
             tool_version: str = '1.0.0') -> dict:
    """Convert an audit report to a SARIF 2.1.0 log."""
    report = report or {}
    findings = report.get('findings', [])

    rules, seen = [], set()
    results = []
    for f in findings:
        rid = f.get('id', 'finding')
        if rid not in seen:
            seen.add(rid)
            rule = {
                'id': rid,
                'name': f.get('title', rid),
                'shortDescription': {'text': f.get('title', rid)},
                'fullDescription': {'text': f.get('remediation', '')},
                'defaultConfiguration': {
                    'level': _SARIF_LEVEL.get(f.get('severity', 'info'), 'note')},
                'properties': {
                    'severity': f.get('severity', 'info'),
                    'category': f.get('category', ''),
                    'scope': f.get('scope', ''),
                    'cis': f.get('cis', ''),
                    'tags': [t for t in (f.get('scope', ''), f.get('category', '')) if t],
                },
            }
            if f.get('cis'):
                rule['helpUri'] = 'https://www.cisecurity.org/benchmark/microsoft_365'
            rules.append(rule)
        affected = f.get('affected', f.get('hosts', [])) or []
        results.append({
            'ruleId': rid,
            'level': _SARIF_LEVEL.get(f.get('severity', 'info'), 'note'),
            'message': {'text': f.get('title', '') + (
                ' — affected: ' + ', '.join(map(str, affected)) if affected else '')},
            'properties': {
                'severity': f.get('severity', 'info'),
                'scope': f.get('scope', ''),
                'cis': f.get('cis', ''),
                'license': f.get('license', ''),
                'affected': list(map(str, affected)),
                'remediation': f.get('remediation', ''),
            },
        })

    return {
        '$schema': 'https://json.schemastore.org/sarif-2.1.0.json',
        'version': '2.1.0',
        'runs': [{
            'tool': {'driver': {
                'name': tool_name,
                'version': tool_version,
                'informationUri': 'https://github.com/xFraylin/404x9-evil-kit',
                'rules': rules,
            }},
            'results': results,
            'properties': {
                'score': report.get('score'),
                'summary': report.get('summary', {}),
                'coverage': report.get('coverage', []),
            },
        }],
    }


def to_oscal(report: dict, title: str = 'DEFENSE Assessment Results') -> dict:
    """Convert an audit report to a simplified OSCAL assessment-results doc."""
    report = report or {}
    findings = report.get('findings', [])
    now = _now()

    observations, oscal_findings = [], []
    for f in findings:
        oid = str(uuid.uuid4())
        affected = f.get('affected', f.get('hosts', [])) or []
        observations.append({
            'uuid': oid,
            'title': f.get('title', ''),
            'description': f.get('remediation', ''),
            'methods': ['EXAMINE'],
            'collected': now,
            'props': [
                {'name': 'severity', 'value': f.get('severity', 'info')},
                {'name': 'scope', 'value': f.get('scope', '')},
                {'name': 'cis-control', 'value': f.get('cis', '')},
                {'name': 'license', 'value': f.get('license', '')},
            ],
            'relevant-evidence': [{'description': str(a)} for a in affected],
        })
        oscal_findings.append({
            'uuid': str(uuid.uuid4()),
            'title': f.get('title', ''),
            'description': f.get('remediation', ''),
            'target': {'type': 'objective-id', 'target-id': f.get('id', ''),
                       'status': {'state': 'not-satisfied'}},
            'related-observations': [{'observation-uuid': oid}],
        })

    return {
        'assessment-results': {
            'uuid': str(uuid.uuid4()),
            'metadata': {
                'title': title,
                'last-modified': now,
                'version': '1.0.0',
                'oscal-version': '1.1.2',
            },
            'import-ap': {'href': ''},
            'results': [{
                'uuid': str(uuid.uuid4()),
                'title': title,
                'description': 'Automated read-only defensive audit (404x9-evil-kit).',
                'start': now,
                'props': [{'name': 'score', 'value': str(report.get('score', ''))}],
                'observations': observations,
                'findings': oscal_findings,
            }],
        }
    }

"""
m365_audit.py — Defensive configuration audit for Microsoft 365 workloads:
Microsoft Intune, Microsoft Defender, Microsoft Purview, Exchange Online and
tenant-wide Microsoft 365 security settings.

Offline-first and dependency-free, like the rest of the DEFENSE module: it runs
over a *normalized* dataset (see schema below) so a full audit works from an
imported JSON/CSV export with no network access, and is unit-testable with
fictitious data. Each finding carries severity, remediation, control-framework
references and the **license/permission** it depends on, so the UI can tell the
operator which checks a given tenant can actually run.

NORMALIZED SCHEMA (all keys optional)
-------------------------------------
``{
  'source': 'm365',
  'intune':   {'compliancePolicies':[{'name','assigned'}],
               'configProfiles':[...], 'noncompliantDevices': int},
  'defender': {'realTimeProtection': bool, 'tamperProtection': bool,
               'edrBlockMode': bool,
               'asrRules':[{'id','mode':'block'|'audit'|'off'}]},
  'purview':  {'dlpPolicies':[...], 'retentionPolicies':[...],
               'auditLogEnabled': bool, 'sensitivityLabels': int},
  'exchange': {'mailboxAuditEnabled': bool, 'externalForwardingAllowed': bool,
               'basicAuthEnabled': bool, 'modernAuthEnabled': bool,
               'dkim':[{'domain','enabled'}], 'transportRules':[...]},
  'm365':     {'securityDefaultsEnabled': bool, 'unifiedAuditLog': bool,
               'legacyAuthBlocked': bool, 'selfServicePasswordReset': bool},
  'teams':    {'externalAccessAllowed': bool, 'guestAccess': bool,
               'anonymousJoin': bool, 'allowFederatedUsers': bool},
  'sharepoint': {'externalSharing': 'anyone'|'existing'|'none',
               'defaultLinkType': 'anonymous'|'organization'|'direct',
               'legacyAuth': bool},
  'onedrive': {'externalSharing': 'anyone'|'existing'|'none',
               'syncUnmanaged': bool},
  'mdo':      {'safeLinks': bool, 'safeAttachments': bool, 'antiPhishing': bool},
  'mcas':     {'enabled': bool, 'anomalyPolicies': int, 'oauthAppPolicies': int},
  'powerplatform': {'tenantIsolation': bool, 'dlpPolicies':[...],
               'environments':[{'name','dlp': bool}]},
}``

Each finding may carry a ``cis`` reference to the CIS Microsoft 365 Foundations
Benchmark; exact control numbering is benchmark-version specific, so the control
*objective* is given and should be matched to the tenant's benchmark version.
"""

from __future__ import annotations

from modules.audit_panel import SEVERITY_ORDER, posture_score, _html_escape, _SEV_COLOR
from modules.identity_audit import _Findings, _b

# License / plan each workload area typically requires (surfaced in the UI).
LIC = {
    'intune':   'Microsoft Intune',
    'defender': 'Microsoft Defender for Endpoint (P1/P2)',
    'defender_asr': 'Microsoft Defender for Endpoint P2 / M365 E5',
    'purview':  'Microsoft Purview (M365 E3/E5)',
    'purview_dlp': 'Microsoft Purview DLP (M365 E5)',
    'exchange': 'Exchange Online',
    'm365':     'Microsoft 365 (all plans)',
    'teams':    'Microsoft Teams (M365)',
    'sharepoint': 'SharePoint Online',
    'onedrive': 'OneDrive for Business',
    'mdo':      'Microsoft Defender for Office 365 (P1/P2)',
    'mcas':     'Microsoft Defender for Cloud Apps',
    'powerplatform': 'Power Platform (per-environment)',
}

# Anchor for CIS control references (exact numbering is benchmark-version
# specific; validate against the tenant's CIS Microsoft 365 Foundations version).
_CIS = 'CIS Microsoft 365 Foundations'


def _rule_intune(data, F):
    intune = data.get('intune')
    if intune is None:
        return
    pols = intune.get('compliancePolicies', [])
    if not pols:
        F.add('m365-intune-no-compliance',
              'No Intune device compliance policies defined', 'high',
              'intune', 'device-compliance',
              'Create and assign compliance policies (encryption, OS version, '
              'password, jailbreak/root) and enforce them via Conditional Access.',
              license=LIC['intune'],
              cis=f'{_CIS}: Intune — ensure device compliance policies are configured')
    elif not any(_b(p.get('assigned')) is not False for p in pols):
        F.add('m365-intune-unassigned-compliance',
              'Intune compliance policies exist but none are assigned', 'medium',
              'intune', 'device-compliance',
              'Assign compliance policies to user/device groups so they take effect.',
              license=LIC['intune'])
    nc = intune.get('noncompliantDevices')
    if isinstance(nc, int) and nc > 0:
        F.add('m365-intune-noncompliant',
              f'{nc} device(s) reported non-compliant in Intune', 'medium',
              'intune', 'device-compliance',
              'Investigate non-compliant devices and block them via Conditional '
              'Access until remediated.', license=LIC['intune'])


def _rule_defender(data, F):
    d = data.get('defender')
    if d is None:
        return
    if _b(d.get('realTimeProtection')) is False:
        F.add('m365-defender-rtp-off',
              'Defender real-time protection is disabled', 'high',
              'defender', 'endpoint-protection',
              'Enable real-time protection and manage antivirus policy centrally '
              'through Intune / Defender.', license=LIC['defender'],
              cis=f'{_CIS}: ensure Microsoft Defender AV real-time protection is on')
    if _b(d.get('tamperProtection')) is False:
        F.add('m365-defender-tamper-off',
              'Defender tamper protection is disabled', 'medium',
              'defender', 'endpoint-protection',
              'Enable tamper protection to stop attackers disabling AV.',
              license=LIC['defender'])
    if _b(d.get('edrBlockMode')) is False:
        F.add('m365-defender-edr-block-off',
              'Defender EDR in block mode is disabled', 'medium',
              'defender', 'endpoint-protection',
              'Turn on EDR in block mode so behavioural detections are remediated.',
              license=LIC['defender'])
    weak = [r for r in (d.get('asrRules') or [])
            if str(r.get('mode', 'off')).lower() != 'block']
    if d.get('asrRules') is not None and weak:
        F.add('m365-defender-asr-not-block',
              'Attack Surface Reduction rules not in block mode', 'medium',
              'defender', 'endpoint-protection',
              'Move validated ASR rules from audit/off to block.',
              license=LIC['defender_asr'],
              evidence=[str(r.get('id', '?')) for r in weak[:20]])


def _rule_purview(data, F):
    p = data.get('purview')
    if p is None:
        return
    if _b(p.get('auditLogEnabled')) is False:
        F.add('m365-purview-audit-disabled',
              'Unified audit logging is disabled', 'high',
              'purview', 'audit',
              'Enable unified audit logging so sign-in/activity events are '
              'retained for investigations.', license=LIC['purview'],
              cis=f'{_CIS}: ensure Microsoft 365 unified audit log is enabled')
    if p.get('dlpPolicies') is not None and not p.get('dlpPolicies'):
        F.add('m365-purview-no-dlp',
              'No Data Loss Prevention (DLP) policies configured', 'medium',
              'purview', 'data-protection',
              'Define DLP policies for sensitive data (PII, financial, secrets) '
              'across Exchange/SharePoint/OneDrive/Teams.',
              license=LIC['purview_dlp'],
              cis=f'{_CIS}: ensure DLP policies are enabled')
    if p.get('retentionPolicies') is not None and not p.get('retentionPolicies'):
        F.add('m365-purview-no-retention',
              'No retention policies configured', 'low',
              'purview', 'data-governance',
              'Apply retention/labeling policies to meet compliance and limit '
              'over-retention.', license=LIC['purview'])


def _rule_exchange(data, F):
    e = data.get('exchange')
    if e is None:
        return
    if _b(e.get('externalForwardingAllowed')) is True:
        F.add('m365-exo-ext-forwarding',
              'Automatic external mail forwarding is allowed', 'high',
              'exchange', 'email-security',
              'Block automatic external forwarding (outbound anti-spam policy) to '
              'cut a common BEC/exfiltration path.', license=LIC['exchange'],
              cis=f'{_CIS}: Exchange Online — block automatic external forwarding')
    if _b(e.get('basicAuthEnabled')) is True:
        F.add('m365-exo-basic-auth',
              'Basic authentication is enabled in Exchange Online', 'high',
              'exchange', 'authentication',
              'Disable Basic auth / enable Modern auth and authentication '
              'policies; Basic auth bypasses MFA.', license=LIC['exchange'],
              cis=f'{_CIS}: Exchange Online — ensure modern auth required, Basic auth blocked')
    if _b(e.get('mailboxAuditEnabled')) is False:
        F.add('m365-exo-mbx-audit-off',
              'Mailbox auditing is disabled', 'medium',
              'exchange', 'audit',
              'Enable mailbox auditing to record mailbox access and actions.',
              license=LIC['exchange'])
    bad_dkim = [d.get('domain', '?') for d in (e.get('dkim') or [])
                if _b(d.get('enabled')) is False]
    if bad_dkim:
        F.add('m365-exo-dkim-missing',
              'DKIM not enabled for one or more accepted domains', 'medium',
              'exchange', 'email-security',
              'Enable DKIM signing (and ensure SPF + DMARC) for every domain.',
              license=LIC['exchange'], affected=bad_dkim,
              cis=f'{_CIS}: ensure DKIM is enabled for all accepted domains')


def _rule_m365(data, F):
    m = data.get('m365')
    if m is None:
        return
    if _b(m.get('securityDefaultsEnabled')) is False and \
       _b(m.get('legacyAuthBlocked')) is False:
        F.add('m365-no-baseline-protection',
              'Neither security defaults nor legacy-auth blocking is in place',
              'high', 'm365', 'baseline',
              'Enable security defaults, or (with Entra ID P1+) Conditional '
              'Access that enforces MFA and blocks legacy authentication.',
              license=LIC['m365'],
              cis=f'{_CIS}: ensure MFA enforced and legacy authentication blocked')
    if _b(m.get('unifiedAuditLog')) is False:
        F.add('m365-unified-audit-off',
              'Microsoft 365 unified audit log is turned off', 'high',
              'm365', 'audit',
              'Turn on the unified audit log for tenant-wide activity visibility.',
              license=LIC['m365'],
              cis=f'{_CIS}: ensure Microsoft 365 unified audit log is enabled')


def _rule_teams(data, F):
    t = data.get('teams')
    if t is None:
        return
    if _b(t.get('anonymousJoin')) is True:
        F.add('m365-teams-anonymous-join',
              'Teams meetings allow anonymous join', 'medium',
              'teams', 'collaboration',
              'Restrict anonymous participants joining meetings unless required; '
              'enforce lobby for external/anonymous users.',
              license=LIC['teams'],
              cis=f'{_CIS}: Teams — restrict anonymous users in meetings')
    if _b(t.get('externalAccessAllowed')) is True and \
       _b(t.get('allowFederatedUsers')) is not False:
        F.add('m365-teams-open-federation',
              'Teams external access (federation) is open to all domains', 'medium',
              'teams', 'collaboration',
              'Scope external access to an allow-list of trusted domains instead '
              'of open federation.', license=LIC['teams'],
              cis=f'{_CIS}: Teams — restrict external/federated access to allowed domains')
    if _b(t.get('guestAccess')) is True:
        F.add('m365-teams-guest-access',
              'Teams guest access is enabled — verify it is governed', 'low',
              'teams', 'collaboration',
              'Govern guest access (access reviews, expiration, restricted '
              'permissions) or disable it if unused.', license=LIC['teams'])


def _rule_sharepoint(data, F):
    sp = data.get('sharepoint')
    if sp is None:
        return
    share = str(sp.get('externalSharing', '')).lower()
    if share == 'anyone':
        F.add('m365-spo-anyone-sharing',
              'SharePoint external sharing set to "Anyone" (anonymous links)',
              'high', 'sharepoint', 'data-sharing',
              'Lower external sharing to "New and existing guests" at most; '
              'disable Anyone (anonymous) links tenant-wide.',
              license=LIC['sharepoint'],
              cis=f'{_CIS}: SharePoint — restrict external/anonymous sharing')
    if str(sp.get('defaultLinkType', '')).lower() == 'anonymous':
        F.add('m365-spo-anon-default-link',
              'SharePoint default sharing link is anonymous', 'medium',
              'sharepoint', 'data-sharing',
              'Set the default link type to "Specific people" to avoid '
              'accidental anonymous exposure.', license=LIC['sharepoint'])
    if _b(sp.get('legacyAuth')) is True:
        F.add('m365-spo-legacy-auth',
              'SharePoint/OneDrive legacy authentication is allowed', 'medium',
              'sharepoint', 'authentication',
              'Block legacy authentication protocols for SharePoint and OneDrive.',
              license=LIC['sharepoint'])


def _rule_onedrive(data, F):
    od = data.get('onedrive')
    if od is None:
        return
    if str(od.get('externalSharing', '')).lower() == 'anyone':
        F.add('m365-odb-anyone-sharing',
              'OneDrive external sharing set to "Anyone" (anonymous links)',
              'high', 'onedrive', 'data-sharing',
              'Restrict OneDrive external sharing to authenticated guests and '
              'disable anonymous links.', license=LIC['onedrive'],
              cis=f'{_CIS}: OneDrive — restrict external/anonymous sharing')
    if _b(od.get('syncUnmanaged')) is True:
        F.add('m365-odb-sync-unmanaged',
              'OneDrive sync allowed on unmanaged (non-compliant) devices', 'medium',
              'onedrive', 'data-protection',
              'Restrict OneDrive sync to Entra-joined/compliant devices only.',
              license=LIC['onedrive'])


def _rule_mdo(data, F):
    mdo = data.get('mdo')
    if mdo is None:
        return
    if _b(mdo.get('safeLinks')) is False:
        F.add('m365-mdo-safelinks-off',
              'Defender for Office 365 Safe Links is not enabled', 'high',
              'mdo', 'email-security',
              'Enable Safe Links policies for email, Teams and Office apps.',
              license=LIC['mdo'],
              cis=f'{_CIS}: ensure Safe Links is enabled')
    if _b(mdo.get('safeAttachments')) is False:
        F.add('m365-mdo-safeattach-off',
              'Defender for Office 365 Safe Attachments is not enabled', 'high',
              'mdo', 'email-security',
              'Enable Safe Attachments (and Safe Attachments for SharePoint/'
              'OneDrive/Teams).', license=LIC['mdo'],
              cis=f'{_CIS}: ensure Safe Attachments is enabled')
    if _b(mdo.get('antiPhishing')) is False:
        F.add('m365-mdo-antiphish-off',
              'Defender for Office 365 anti-phishing policy is not configured',
              'high', 'mdo', 'email-security',
              'Configure anti-phishing policies with mailbox intelligence and '
              'impersonation protection.', license=LIC['mdo'],
              cis=f'{_CIS}: ensure anti-phishing policies are configured')


def _rule_mcas(data, F):
    mc = data.get('mcas')
    if mc is None:
        return
    if _b(mc.get('enabled')) is False:
        F.add('m365-mcas-disabled',
              'Defender for Cloud Apps (app governance) is not enabled', 'medium',
              'mcas', 'cloud-app-security',
              'Enable Defender for Cloud Apps to monitor OAuth apps, anomalies '
              'and shadow IT.', license=LIC['mcas'])
        return
    if mc.get('oauthAppPolicies') is not None and not int(mc.get('oauthAppPolicies') or 0):
        F.add('m365-mcas-no-oauth-policies',
              'No OAuth app governance policies in Defender for Cloud Apps',
              'medium', 'mcas', 'cloud-app-security',
              'Create OAuth app policies to flag/revoke risky third-party consent.',
              license=LIC['mcas'])
    if mc.get('anomalyPolicies') is not None and not int(mc.get('anomalyPolicies') or 0):
        F.add('m365-mcas-no-anomaly',
              'No anomaly detection policies in Defender for Cloud Apps', 'low',
              'mcas', 'cloud-app-security',
              'Enable anomaly detection policies (impossible travel, mass '
              'download, etc.).', license=LIC['mcas'])


def _rule_powerplatform(data, F):
    pp = data.get('powerplatform')
    if pp is None:
        return
    envs = pp.get('environments') or []
    no_dlp_envs = [e.get('name', '?') for e in envs if _b(e.get('dlp')) is False]
    if (pp.get('dlpPolicies') is not None and not pp.get('dlpPolicies')) or no_dlp_envs:
        F.add('m365-pp-no-dlp',
              'Power Platform environments without DLP policies', 'high',
              'powerplatform', 'data-protection',
              'Apply Power Platform DLP policies separating business/non-business '
              'connectors in every environment (incl. the default).',
              license=LIC['powerplatform'],
              affected=no_dlp_envs or None,
              cis=f'{_CIS}: Power Platform — ensure DLP policies are configured')
    if _b(pp.get('tenantIsolation')) is False:
        F.add('m365-pp-no-isolation',
              'Power Platform tenant isolation is disabled', 'medium',
              'powerplatform', 'data-protection',
              'Enable tenant isolation to block cross-tenant Power Platform '
              'connections.', license=LIC['powerplatform'])


_RULES = [_rule_intune, _rule_defender, _rule_purview, _rule_exchange, _rule_m365,
          _rule_teams, _rule_sharepoint, _rule_onedrive, _rule_mdo, _rule_mcas,
          _rule_powerplatform]

# Workload area → the top-level data key(s) that must be present to evaluate it.
# Used to distinguish *evaluated* controls from those *not verified* for lack of
# data (and, for live pulls, lack of permission/license).
AREA_KEYS = {
    'intune': 'intune', 'defender': 'defender', 'purview': 'purview',
    'exchange': 'exchange', 'm365': 'm365', 'teams': 'teams',
    'sharepoint': 'sharepoint', 'onedrive': 'onedrive', 'mdo': 'mdo',
    'mcas': 'mcas', 'powerplatform': 'powerplatform',
}


def _coverage(data):
    """Report which workload areas were evaluated vs not verifiable (no data)."""
    cov = []
    for area, key in AREA_KEYS.items():
        present = data.get(key) is not None
        cov.append({
            'area': area,
            'status': 'evaluated' if present else 'not_evaluated',
            'reason': '' if present else 'sin datos (sección ausente en el import o sin permiso/licencia)',
            'license': LIC.get(area, ''),
        })
    return cov


def run_m365_audit(data: dict) -> dict:
    """Run every M365-workload rule over a normalized dataset."""
    data = data or {}
    F = _Findings()
    for rule in _RULES:
        rule(data, F)
    findings = F.list()

    summary = {sev: 0 for sev in SEVERITY_ORDER}
    by_scope: dict[str, int] = {}
    licenses = set()
    for f in findings:
        summary[f['severity']] = summary.get(f['severity'], 0) + 1
        by_scope[f['scope']] = by_scope.get(f['scope'], 0) + 1
        if f.get('license'):
            licenses.add(f['license'])
    summary['total'] = len(findings)

    coverage = _coverage(data)
    return {
        'source': data.get('source', 'm365'),
        'findings': findings,
        'summary': summary,
        'by_scope': by_scope,
        'licenses': sorted(licenses),
        'coverage': coverage,
        'evaluated': [c['area'] for c in coverage if c['status'] == 'evaluated'],
        'not_evaluated': [c['area'] for c in coverage if c['status'] != 'evaluated'],
        'score': posture_score(findings),
    }


def load_json(text):
    """Load a JSON string/obj into the normalized M365 schema. Unknown shapes
    pass through (already-normalized assumption)."""
    import json as _json
    obj = text if isinstance(text, dict) else _json.loads(text or '{}')
    if not isinstance(obj, dict):
        raise ValueError('El JSON de M365 debe ser un objeto.')
    return obj


def render_m365_html(report: dict, generated: str = '') -> str:
    report = report or {}
    esc = _html_escape
    summary = report.get('summary', {})
    chips = ''.join(
        f'<span class="chip" style="color:{_SEV_COLOR.get(s, "#888")};'
        f'border-color:{_SEV_COLOR.get(s, "#888")}44">{s}: {summary.get(s, 0)}</span>'
        for s in ('critical', 'high', 'medium', 'low', 'info'))
    scope_chips = ''.join(
        f'<span class="chip" style="color:#00d8ff;border-color:#0a2030">'
        f'{esc(k)}: {v}</span>' for k, v in report.get('by_scope', {}).items())
    cards = []
    for f in report.get('findings', []):
        color = _SEV_COLOR.get(f.get('severity', 'info'), '#888')
        aff = ', '.join(esc(a) for a in f.get('affected', [])) or '—'
        lic = f.get('license', '')
        cards.append(f'''
    <div class="card" style="border-left:3px solid {color}">
      <div class="card-h"><span class="sev" style="background:{color}">
        {esc(f.get('severity'))}</span>
        <span class="scope">{esc(f.get('scope'))}</span>{esc(f.get('title'))}</div>
      <div class="meta"><b>Category:</b> {esc(f.get('category'))} &nbsp;·&nbsp;
        <b>Affected:</b> {aff}{(" &nbsp;·&nbsp; <b>License:</b> " + esc(lic)) if lic else ""}</div>
      <div class="rem"><b>Remediation:</b> {esc(f.get('remediation'))}</div>
      {('<div class="meta"><b>CIS:</b> ' + esc(f.get('cis')) + '</div>') if f.get('cis') else ''}
    </div>''')
    body = ''.join(cards) if cards else '<p class="none">No M365 findings.</p>'
    not_eval = [c for c in report.get('coverage', []) if c.get('status') != 'evaluated']
    cov_html = ''
    if not_eval:
        items = ''.join(f'<li>{esc(c["area"])} — {esc(c["reason"])}</li>' for c in not_eval)
        cov_html = (f'<div class="cov"><b>No verificado ({len(not_eval)}):</b>'
                    f'<ul>{items}</ul></div>')
    return f'''<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>Microsoft 365 Posture</title>
<style>
:root{{--g:#00ff88;--bg:#030604;--bg2:#060c08;--brd:#163019;--txt:#c8ffdc;--mut:#3d8a56}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:'JetBrains Mono',Consolas,monospace;background:var(--bg);color:var(--txt);font-size:13px;padding:20px}}
.wrap{{max-width:1000px;margin:0 auto}}h1{{color:var(--g);font-size:20px;letter-spacing:3px}}
.sub{{color:var(--mut);font-size:11px;margin-bottom:12px}}
.score{{font-size:40px;font-weight:700;color:var(--g);margin:8px 0}}
.chip{{display:inline-block;font-size:11px;padding:2px 9px;margin:0 6px 6px 0;border:1px solid;border-radius:3px}}
.card{{background:var(--bg2);border:1px solid var(--brd);border-radius:4px;padding:12px 14px;margin-bottom:10px}}
.card-h{{font-size:14px;font-weight:700;margin-bottom:6px;display:flex;gap:8px;flex-wrap:wrap;align-items:center}}
.sev{{color:#030604;font-size:10px;font-weight:700;padding:1px 7px;border-radius:3px;text-transform:uppercase}}
.scope{{color:#00d8ff;font-size:10px;border:1px solid #0a2030;padding:1px 6px;border-radius:3px;text-transform:uppercase}}
.meta,.rem{{font-size:12px;margin:3px 0}}.meta b,.rem b{{color:var(--mut)}}.none{{color:var(--mut);padding:20px 0}}
.cov{{border:1px dashed var(--brd);border-radius:4px;padding:8px 12px;margin-bottom:12px;color:var(--mut);font-size:11px}}.cov ul{{margin:4px 0 0 18px}}
@media print{{body{{background:#fff;color:#111}}.card{{background:#fff}}h1,.score{{color:#1a6e33}}}}
</style></head><body><div class="wrap">
  <h1>MICROSOFT 365 POSTURE</h1>
  <div class="sub">404x9-evil-kit · {esc(generated)}</div>
  <div class="score">{esc(report.get('score', 0))}<span style="font-size:16px;color:var(--mut)">/100</span></div>
  <div>{chips}</div><div style="margin-bottom:8px">{scope_chips}</div>
  {cov_html}
  {body}
</div></body></html>'''

"""
identity_audit.py — Identity configuration audit for Active Directory, Microsoft
Entra ID, Microsoft Entra Domain Services and hybrid environments.

Design goals
------------
* **Offline-first & dependency-free.** The engine operates on a *normalized*
  Python dict (see ``NORMALIZED SCHEMA`` below). Importers turn Microsoft Graph
  JSON exports, generic JSON and per-entity CSV into that schema, so a full
  audit can run with no network access and is trivially unit-testable with
  fictitious data.
* **Read-only by nature.** Nothing here mutates a directory or stores a
  credential. A live connector (modules/graph_connect.py) may *feed* this engine
  with data pulled read-only, but the audit logic never sees a secret.
* **Actionable output.** Every finding carries severity, the affected objects,
  a remediation note, references and a mapping to control frameworks
  (CIS Microsoft 365 / CIS Microsoft Entra, and MITRE ATT&CK mitigations).

NORMALIZED SCHEMA (all keys optional)
-------------------------------------
``{
  'source': 'entra'|'ad'|'eds'|'hybrid',
  'tenant': str,
  'users': [{'upn','displayName','enabled','userType'('member'|'guest'),
             'isPrivileged','mfaRegistered','lastSignIn'(ISO),'onPremSync',
             'pwdNeverExpires'}],
  'roles': [{'name','privileged'(bool),'members':[upn]}],
  'caPolicies': [{'name','state'('enabled'|'disabled'|'reportOnly'),
                  'blocksLegacyAuth'(bool),'requiresMfa'(bool),
                  'targetsAdmins'(bool)}],
  'appRegistrations': [{'displayName','multiTenant'(bool),
                        'credentials':[{'type','expired'(bool),
                                        'daysToExpiry'(int|None)}],
                        'graphAppRoles':[str]}],
  'servicePrincipals': [{'displayName','enabled','riskyGrants':[str]}],
  'devices': [{'displayName','os','compliant','managed','lastSignIn'(ISO)}],
  'pimAssignments': [{'principal','role','assignmentType'
                      ('eligible'|'active'|'permanent'),'privileged'(bool)}],
  'signInLogs': [{'user','legacyAuth'(bool),'status'}],
  'secureScore': {'current':float,'max':float},
  'adUsers': [{'sam','passwdNotReqd','preauthNotReq','pwdNeverExpires',
               'adminCount','unconstrainedDelegation','spns':[str]}],
  'adMeta': {'krbtgtPwdAgeDays':int,'machineAccountQuota':int,
             'functionalLevel':str},
}``
"""

from __future__ import annotations

from datetime import datetime, timezone

from modules.audit_panel import (
    SEVERITY_ORDER, posture_score, _html_escape, _SEV_COLOR,
)


def _b(value):
    """Tri-state truthiness that handles real booleans (unlike the string-only
    helper in audit_panel): True / False / None (unknown)."""
    if isinstance(value, bool):
        return value
    if value is None:
        return None
    s = str(value).strip().lower()
    if s in {'true', 'yes', '1', 'enabled', 'required'}:
        return True
    if s in {'false', 'no', '0', 'disabled', 'not required', ''}:
        return False
    return None

# ── Control-framework references ───────────────────────────────────────────────
_FW = {
    'cis_entra_admins': 'CIS Microsoft Entra ID 1.1 (limit Global Administrators)',
    'cis_entra_mfa': 'CIS Microsoft Entra ID 2.x (require MFA for all/admin users)',
    'cis_entra_legacy': 'CIS Microsoft Entra ID 4.x (block legacy authentication)',
    'cis_entra_guest': 'CIS Microsoft Entra ID 1.3 (guest access restrictions)',
    'cis_entra_apps': 'CIS Microsoft Entra ID 5.x (application & consent governance)',
    'mitre_m1032': 'MITRE ATT&CK M1032 (Multi-factor Authentication)',
    'mitre_m1026': 'MITRE ATT&CK M1026 (Privileged Account Management)',
    'mitre_t1110': 'MITRE ATT&CK T1110 (Brute Force / legacy auth)',
    'mitre_t1098': 'MITRE ATT&CK T1098 (Account Manipulation)',
    'mitre_t1558': 'MITRE ATT&CK T1558 (Steal or Forge Kerberos Tickets)',
}


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _days_since(iso: str):
    """Whole days since an ISO timestamp, or None if unparseable/empty."""
    if not iso:
        return None
    try:
        s = str(iso).replace('Z', '+00:00')
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (_now_utc() - dt).days
    except (ValueError, TypeError):
        return None


class _Findings:
    """Accumulator that dedupes by finding id and merges affected/evidence."""

    def __init__(self):
        self._by_id: dict[str, dict] = {}

    def add(self, fid, title, severity, scope, category, remediation,
            references=(), frameworks=(), affected=None, evidence=None,
            license='', cis=''):
        f = self._by_id.get(fid)
        if f is None:
            f = {
                'id': fid, 'title': title, 'severity': severity, 'scope': scope,
                'category': category, 'remediation': remediation,
                'references': list(references), 'frameworks': list(frameworks),
                'license': license, 'cis': cis, 'affected': [], 'evidence': [],
            }
            self._by_id[fid] = f
        for a in (affected or []):
            if a and a not in f['affected']:
                f['affected'].append(a)
        for e in (evidence or []):
            if e and e not in f['evidence'] and len(f['evidence']) < 30:
                f['evidence'].append(e)
        return f

    def list(self):
        return sorted(self._by_id.values(),
                      key=lambda f: (SEVERITY_ORDER.get(f['severity'], 9), f['id']))


# Well-known high-risk Microsoft Graph application permissions (app roles).
RISKY_GRAPH_ROLES = {
    'RoleManagement.ReadWrite.Directory', 'Directory.ReadWrite.All',
    'Application.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All',
    'Group.ReadWrite.All', 'User.ReadWrite.All',
    'PrivilegedAccess.ReadWrite.AzureAD',
}


# ── Rule set ────────────────────────────────────────────────────────────────────

def _rule_users(data, F):
    stale_days = 90
    for u in data.get('users', []):
        upn = u.get('upn') or u.get('displayName') or '?'
        priv = _b(u.get('isPrivileged')) is True
        mfa = _b(u.get('mfaRegistered'))
        if priv and mfa is False:
            F.add('idn-admin-no-mfa',
                  'Privileged account without MFA registered', 'critical',
                  'entra', 'authentication',
                  'Require and register strong MFA for every privileged account; '
                  'enforce via a Conditional Access policy scoped to admin roles.',
                  frameworks=[_FW['cis_entra_mfa'], _FW['mitre_m1032'],
                              _FW['mitre_m1026']],
                  affected=[upn])
        elif mfa is False and (u.get('userType') or 'member') == 'member':
            F.add('idn-user-no-mfa',
                  'Member user without MFA registered', 'high',
                  'entra', 'authentication',
                  'Roll out MFA registration to all users and enforce MFA via '
                  'Conditional Access (or security defaults).',
                  frameworks=[_FW['cis_entra_mfa'], _FW['mitre_m1032']],
                  affected=[upn])
        if priv and (u.get('userType') == 'guest'):
            F.add('idn-guest-privileged',
                  'Guest (external) account holds a privileged role', 'high',
                  'entra', 'privilege',
                  'Remove privileged roles from guest accounts; use PIM eligible '
                  'assignments for any legitimate external admin.',
                  frameworks=[_FW['cis_entra_guest'], _FW['mitre_m1026']],
                  affected=[upn])
        days = _days_since(u.get('lastSignIn'))
        if _b(u.get('enabled')) is not False and days is not None and days > stale_days:
            F.add('idn-stale-user',
                  f'Enabled account dormant > {stale_days} days', 'medium',
                  'entra', 'lifecycle',
                  'Disable or remove accounts with no recent sign-in; apply an '
                  'access-review / joiner-mover-leaver process.',
                  affected=[f'{upn} ({days}d)'])


def _rule_roles(data, F):
    max_ga = 5
    for r in data.get('roles', []):
        if not (_b(r.get('privileged')) is True or
                'global administrator' in str(r.get('name', '')).lower()):
            continue
        members = r.get('members', []) or []
        if 'global administrator' in str(r.get('name', '')).lower() and len(members) > max_ga:
            F.add('idn-too-many-global-admins',
                  f'More than {max_ga} Global Administrators', 'high',
                  'entra', 'privilege',
                  'Reduce Global Administrators to the minimum (2–4 break-glass + '
                  'daily admins on scoped roles). Prefer least-privileged roles.',
                  frameworks=[_FW['cis_entra_admins'], _FW['mitre_m1026']],
                  affected=[r.get('name', '')], evidence=[f'{len(members)} members'])


def _rule_ca(data, F):
    pols = data.get('caPolicies')
    if pols is None:
        return  # no CA data supplied → do not guess
    enabled = [p for p in pols if str(p.get('state')) == 'enabled']
    if not enabled:
        F.add('idn-no-ca-enabled',
              'No enabled Conditional Access policies', 'high',
              'entra', 'conditional-access',
              'Define baseline Conditional Access: require MFA for admins and '
              'users, and block legacy authentication.',
              frameworks=[_FW['cis_entra_mfa'], _FW['cis_entra_legacy']])
        return
    if not any(_b(p.get('blocksLegacyAuth')) is True for p in enabled):
        F.add('idn-legacy-auth-not-blocked',
              'Legacy authentication is not blocked by Conditional Access', 'high',
              'entra', 'conditional-access',
              'Create a CA policy that blocks legacy authentication clients '
              '(they bypass MFA).',
              frameworks=[_FW['cis_entra_legacy'], _FW['mitre_t1110']])
    if not any(_b(p.get('requiresMfa')) is True and
               _b(p.get('targetsAdmins')) is True for p in enabled):
        F.add('idn-no-mfa-for-admins',
              'No Conditional Access policy enforces MFA for administrators',
              'high', 'entra', 'conditional-access',
              'Require MFA for all directory roles via a dedicated CA policy.',
              frameworks=[_FW['cis_entra_mfa'], _FW['mitre_m1032']])
    if pols and all(str(p.get('state')) == 'reportOnly' for p in pols):
        F.add('idn-ca-reportonly',
              'All Conditional Access policies are report-only', 'medium',
              'entra', 'conditional-access',
              'Move validated report-only policies to enabled so they are '
              'actually enforced.')


def _rule_apps(data, F):
    for a in data.get('appRegistrations', []):
        name = a.get('displayName', '?')
        for c in a.get('credentials', []) or []:
            if _b(c.get('expired')) is True:
                F.add('idn-app-expired-cred',
                      'App registration keeps an expired credential', 'low',
                      'entra', 'applications',
                      'Remove expired client secrets/certificates to reduce '
                      'attack surface and confusion.',
                      frameworks=[_FW['cis_entra_apps']], affected=[name])
            d = c.get('daysToExpiry')
            if d is None or (isinstance(d, int) and d > 180):
                F.add('idn-app-long-cred',
                      'App credential with no/very long expiry (> 180 days)',
                      'medium', 'entra', 'applications',
                      'Use short-lived credentials or managed identities; rotate '
                      'secrets regularly and prefer certificates.',
                      frameworks=[_FW['cis_entra_apps'], _FW['mitre_t1098']],
                      affected=[name])
        risky = set(a.get('graphAppRoles', []) or []) & RISKY_GRAPH_ROLES
        if risky:
            F.add('idn-app-risky-graph-perms',
                  'App registration requests high-risk Microsoft Graph permissions',
                  'critical', 'entra', 'applications',
                  'Review and remove tenant-takeover-capable permissions '
                  '(RoleManagement.ReadWrite.Directory, Application.ReadWrite.All, '
                  'etc.). Apply least privilege and admin-consent governance.',
                  frameworks=[_FW['cis_entra_apps'], _FW['mitre_t1098']],
                  affected=[name], evidence=sorted(risky))
        if _b(a.get('multiTenant')) is True and (a.get('credentials')):
            F.add('idn-multitenant-app-cred',
                  'Multi-tenant app registration carries credentials', 'medium',
                  'entra', 'applications',
                  'Scrutinise multi-tenant apps with credentials; restrict who can '
                  'consent and verify publisher.',
                  frameworks=[_FW['cis_entra_apps']], affected=[name])


def _rule_sps(data, F):
    for sp in data.get('servicePrincipals', []):
        risky = set(sp.get('riskyGrants', []) or []) & RISKY_GRAPH_ROLES
        if risky:
            F.add('idn-sp-risky-consent',
                  'Enterprise app / service principal granted high-risk scopes',
                  'high', 'entra', 'applications',
                  'Revoke dangerous delegated/application grants; require admin '
                  'consent workflow and periodic consent reviews.',
                  frameworks=[_FW['cis_entra_apps'], _FW['mitre_t1098']],
                  affected=[sp.get('displayName', '?')], evidence=sorted(risky))


def _rule_devices(data, F):
    for d in data.get('devices', []):
        name = d.get('displayName', '?')
        if _b(d.get('managed')) is True and _b(d.get('compliant')) is False:
            F.add('idn-noncompliant-device',
                  'Managed device reported non-compliant', 'medium',
                  'entra', 'devices',
                  'Investigate compliance failures; enforce device compliance in '
                  'Conditional Access.',
                  affected=[name])
        days = _days_since(d.get('lastSignIn'))
        if days is not None and days > 90:
            F.add('idn-stale-device',
                  'Stale device object (no activity > 90 days)', 'low',
                  'entra', 'devices',
                  'Clean up stale device records to keep an accurate inventory.',
                  affected=[f'{name} ({days}d)'])


def _rule_pim(data, F):
    for p in data.get('pimAssignments', []):
        if _b(p.get('privileged')) is True and \
           str(p.get('assignmentType')) in ('permanent', 'active'):
            F.add('idn-standing-privileged',
                  'Standing (non-JIT) assignment to a privileged role', 'high',
                  'entra', 'privilege',
                  'Convert permanent privileged assignments to PIM *eligible* '
                  '(just-in-time) with approval and time limits.',
                  frameworks=[_FW['mitre_m1026']],
                  affected=[f"{p.get('principal', '?')} → {p.get('role', '?')}"])


def _rule_signins(data, F):
    logs = data.get('signInLogs', []) or []
    legacy = [l for l in logs if _b(l.get('legacyAuth')) is True]
    if legacy:
        F.add('idn-legacy-auth-observed',
              'Legacy authentication sign-ins observed', 'high',
              'entra', 'authentication',
              'Legacy auth bypasses MFA — block it in Conditional Access and '
              'migrate the affected clients to modern auth.',
              frameworks=[_FW['cis_entra_legacy'], _FW['mitre_t1110']],
              affected=sorted({l.get('user', '?') for l in legacy}))


def _rule_secure_score(data, F):
    s = data.get('secureScore')
    if not s or not s.get('max'):
        return
    pct = 100.0 * float(s.get('current', 0)) / float(s['max'])
    if pct < 50:
        F.add('idn-low-secure-score',
              f'Identity Secure Score is low ({pct:.0f}%)', 'medium',
              'entra', 'posture',
              'Work through the Microsoft Secure Score recommendations, '
              'prioritising identity controls (MFA, legacy auth, admin roles).',
              evidence=[f"{s.get('current')} / {s.get('max')}"])


def _rule_ad(data, F):
    for u in data.get('adUsers', []):
        sam = u.get('sam', '?')
        if _b(u.get('passwdNotReqd')) is True:
            F.add('ad-passwd-notreqd',
                  'AD account with PASSWD_NOTREQD set', 'high', 'ad',
                  'account-policy',
                  'Clear the "Password not required" flag and enforce a strong '
                  'password policy / fine-grained password policy.',
                  frameworks=[_FW['mitre_t1110']], affected=[sam])
        if _b(u.get('preauthNotReq')) is True:
            F.add('ad-asrep-roastable',
                  'AD account without Kerberos pre-authentication (AS-REP roastable)',
                  'high', 'ad', 'kerberos',
                  'Enable Kerberos pre-authentication on the account and use a '
                  'long, random password.',
                  frameworks=[_FW['mitre_t1558']], affected=[sam])
        if _b(u.get('unconstrainedDelegation')) is True:
            F.add('ad-unconstrained-deleg',
                  'Unconstrained Kerberos delegation configured', 'critical',
                  'ad', 'delegation',
                  'Replace unconstrained delegation with constrained/RBCD, and '
                  'mark sensitive accounts as "cannot be delegated".',
                  frameworks=[_FW['mitre_t1558'], _FW['mitre_m1026']],
                  affected=[sam])
        if _b(u.get('pwdNeverExpires')) is True and int(u.get('adminCount', 0) or 0) == 1:
            F.add('ad-admin-pwd-never-expires',
                  'Privileged AD account with non-expiring password', 'medium',
                  'ad', 'account-policy',
                  'Remove "password never expires" from privileged accounts; '
                  'rotate credentials and consider tiered admin.',
                  affected=[sam])
        if u.get('spns') and int(u.get('adminCount', 0) or 0) == 1:
            F.add('ad-kerberoastable-admin',
                  'Privileged account is Kerberoastable (has SPNs)', 'high',
                  'ad', 'kerberos',
                  'Use (g)MSA for service accounts or set 25+ char random '
                  'passwords; remove unnecessary SPNs from admin accounts.',
                  frameworks=[_FW['mitre_t1558']], affected=[sam])

    meta = data.get('adMeta') or {}
    age = meta.get('krbtgtPwdAgeDays')
    if isinstance(age, int) and age > 180:
        F.add('ad-krbtgt-old',
              f'krbtgt password not rotated in {age} days', 'medium', 'ad',
              'kerberos',
              'Rotate the krbtgt password (twice, spaced by replication) to '
              'invalidate forged Golden Tickets.',
              frameworks=[_FW['mitre_t1558']])
    maq = meta.get('machineAccountQuota')
    if isinstance(maq, int) and maq > 0:
        F.add('ad-machine-account-quota',
              f'ms-DS-MachineAccountQuota = {maq} (non-zero)', 'medium', 'ad',
              'account-policy',
              'Set ms-DS-MachineAccountQuota to 0 so standard users cannot join '
              'rogue computer accounts (RBCD / noPac abuse).',
              frameworks=[_FW['mitre_t1098']])


def _rule_id_protection(data, F):
    """Entra ID Protection — requires Entra ID P2 (license-gated)."""
    for ru in data.get('riskyUsers', []) or []:
        level = str(ru.get('riskLevel', '')).lower()
        if level in ('high', 'medium'):
            F.add('idn-risky-user',
                  'Entra ID Protection flagged a risky user', 'high',
                  'entra', 'identity-protection',
                  'Investigate and remediate risky users (force password reset / '
                  'require re-registration); automate via a risk-based CA policy.',
                  frameworks=[_FW['mitre_t1098']],
                  affected=[f"{ru.get('upn', ru.get('id', '?'))} ({level})"])
    for rs in data.get('riskySignIns', []) or []:
        if str(rs.get('riskLevel', '')).lower() in ('high', 'medium'):
            F.add('idn-risky-signin',
                  'Entra ID Protection flagged risky sign-ins', 'medium',
                  'entra', 'identity-protection',
                  'Enable sign-in risk-based Conditional Access to challenge or '
                  'block risky sign-ins automatically.',
                  frameworks=[_FW['mitre_t1110']],
                  affected=[rs.get('upn', rs.get('user', '?'))])


def _rule_consent_grants(data, F):
    """Risky OAuth consent grants (illicit-consent / phishing surface)."""
    for g in data.get('oauth2Grants', []) or []:
        scopes = g.get('scopes') or g.get('scope') or []
        if isinstance(scopes, str):
            scopes = scopes.split()
        risky = set(scopes) & RISKY_GRAPH_ROLES
        consent = str(g.get('consentType', '')).lower()
        if risky or consent == 'allprincipals':
            F.add('idn-risky-oauth-consent',
                  'High-privilege OAuth consent grant to an application', 'high',
                  'entra', 'applications',
                  'Review tenant-wide (admin) consents; enable an admin-consent '
                  'workflow and restrict user consent to verified publishers / '
                  'low-risk permissions.',
                  frameworks=[_FW['cis_entra_apps'], _FW['mitre_t1098']],
                  affected=[g.get('clientApp', g.get('clientId', '?'))],
                  evidence=sorted(risky) or [consent])


def _rule_hybrid(data, F):
    """Hybrid cross-check: privileged roles held by on-prem-synced accounts."""
    if str(data.get('source', '')).lower() not in ('hybrid', ''):
        return
    for u in data.get('users', []):
        if _b(u.get('isPrivileged')) is True and _b(u.get('onPremSync')) is True:
            F.add('idn-hybrid-privileged-synced',
                  'Privileged cloud role held by an on-prem-synced account', 'high',
                  'hybrid', 'privilege',
                  'Use cloud-only accounts for Entra privileged roles; a '
                  'compromise on-prem should not grant cloud admin (tiered admin / '
                  'break-glass separation).',
                  frameworks=[_FW['mitre_m1026']],
                  affected=[u.get('upn', '?')])


_RULES = [
    _rule_users, _rule_roles, _rule_ca, _rule_apps, _rule_sps, _rule_devices,
    _rule_pim, _rule_signins, _rule_secure_score, _rule_ad,
    _rule_id_protection, _rule_consent_grants, _rule_hybrid,
]


def run_identity_audit(data: dict) -> dict:
    """Run every rule over a normalized identity dataset and return a report."""
    data = data or {}
    F = _Findings()
    for rule in _RULES:
        rule(data, F)
    findings = F.list()

    summary = {sev: 0 for sev in SEVERITY_ORDER}
    by_scope: dict[str, int] = {}
    for f in findings:
        summary[f['severity']] = summary.get(f['severity'], 0) + 1
        by_scope[f['scope']] = by_scope.get(f['scope'], 0) + 1
    summary['total'] = len(findings)
    coverage = _identity_coverage(data)

    return {
        'source': data.get('source', 'unknown'),
        'tenant': data.get('tenant', ''),
        'findings': findings,
        'summary': summary,
        'by_scope': by_scope,
        'coverage': coverage,
        'evaluated': [c['area'] for c in coverage if c['status'] == 'evaluated'],
        'not_evaluated': [c['area'] for c in coverage if c['status'] != 'evaluated'],
        'score': posture_score(findings),
        'counts': {
            'users': len(data.get('users', []) or []),
            'roles': len(data.get('roles', []) or []),
            'caPolicies': len(data.get('caPolicies', []) or []),
            'appRegistrations': len(data.get('appRegistrations', []) or []),
            'servicePrincipals': len(data.get('servicePrincipals', []) or []),
            'devices': len(data.get('devices', []) or []),
            'adUsers': len(data.get('adUsers', []) or []),
        },
    }


# Identity audit area → data key that must be present to evaluate it. Lets the
# UI/report distinguish evaluated controls from those not verifiable (no data,
# permission or license — e.g. PIM/ID Protection need Entra ID P2).
IDENTITY_AREA_KEYS = {
    'users': ('users', ''),
    'roles': ('roles', ''),
    'conditionalAccess': ('caPolicies', 'requires Entra ID P1+ and Policy.Read.All'),
    'appRegistrations': ('appRegistrations', ''),
    'servicePrincipals': ('servicePrincipals', ''),
    'devices': ('devices', ''),
    'pim': ('pimAssignments', 'requires Entra ID P2 (PIM)'),
    'signIns': ('signInLogs', 'requires AuditLog.Read.All'),
    'identityProtection': ('riskyUsers', 'requires Entra ID P2 (Identity Protection)'),
    'consentGrants': ('oauth2Grants', ''),
    'secureScore': ('secureScore', ''),
    'activeDirectory': ('adUsers', 'on-prem AD export (LDAP/LDAPS)'),
}


def _identity_coverage(data):
    cov = []
    for area, (key, hint) in IDENTITY_AREA_KEYS.items():
        present = data.get(key) is not None
        reason = ''
        if not present:
            reason = 'sin datos'
            if hint:
                reason += ' · ' + hint
        cov.append({'area': area,
                    'status': 'evaluated' if present else 'not_evaluated',
                    'reason': reason})
    return cov


# ── Importers (Graph JSON / generic JSON / CSV) ────────────────────────────────

def _val(obj):
    """Microsoft Graph collections are wrapped as {'value': [...]}."""
    if isinstance(obj, dict) and 'value' in obj and isinstance(obj['value'], list):
        return obj['value']
    if isinstance(obj, list):
        return obj
    return []


def normalize_graph(bundle: dict) -> dict:
    """Best-effort mapping of a Microsoft Graph JSON bundle to the normalized
    schema. ``bundle`` is a dict whose keys are Graph resource names (each a
    Graph response or a plain list). Unknown fields are ignored; absent
    collections simply yield no findings for their rules."""
    bundle = bundle or {}
    out: dict = {'source': bundle.get('source', 'entra'),
                 'tenant': bundle.get('tenant', '')}

    # Users (optionally enriched with a upn->mfa map under 'mfaRegistration').
    mfa_map = {}
    for m in _val(bundle.get('mfaRegistration')):
        upn = (m.get('userPrincipalName') or m.get('upn') or '').lower()
        if upn:
            mfa_map[upn] = bool(m.get('isMfaRegistered', m.get('mfaRegistered')))
    users = []
    for u in _val(bundle.get('users')):
        upn = u.get('userPrincipalName') or u.get('upn') or ''
        last = ((u.get('signInActivity') or {}).get('lastSignInDateTime')
                or u.get('lastSignIn'))
        users.append({
            'upn': upn,
            'displayName': u.get('displayName', ''),
            'enabled': u.get('accountEnabled', u.get('enabled', True)),
            'userType': (u.get('userType') or 'member').lower(),
            'isPrivileged': u.get('isPrivileged', False),
            'mfaRegistered': mfa_map.get(upn.lower(), u.get('mfaRegistered')),
            'lastSignIn': last,
            'onPremSync': u.get('onPremisesSyncEnabled', u.get('onPremSync')),
            'pwdNeverExpires': 'DisablePasswordExpiration' in
                               (u.get('passwordPolicies') or ''),
        })
    if users:
        out['users'] = users

    roles = []
    for r in _val(bundle.get('directoryRoles') or bundle.get('roles')):
        members = [m.get('userPrincipalName') or m.get('upn') or m.get('id')
                   for m in _val(r.get('members'))] or r.get('members', [])
        name = r.get('displayName') or r.get('name') or ''
        roles.append({'name': name, 'members': members,
                      'privileged': r.get('privileged',
                                          'admin' in name.lower())})
    if roles:
        out['roles'] = roles

    cps = []
    for p in _val(bundle.get('conditionalAccess') or bundle.get('caPolicies')):
        gc = p.get('grantControls') or {}
        built = [str(x).lower() for x in (gc.get('builtInControls') or [])]
        conds = p.get('conditions') or {}
        client_apps = [str(x).lower() for x in (conds.get('clientAppTypes') or [])]
        users_cond = conds.get('users') or {}
        roles_incl = users_cond.get('includeRoles') or p.get('includeRoles') or []
        cps.append({
            'name': p.get('displayName') or p.get('name') or '',
            'state': p.get('state', 'enabled'),
            'requiresMfa': p.get('requiresMfa', 'mfa' in built),
            'blocksLegacyAuth': p.get('blocksLegacyAuth',
                                      'block' in built and
                                      any('legacy' in c or 'other' in c
                                          for c in client_apps)),
            'targetsAdmins': p.get('targetsAdmins', bool(roles_incl)),
        })
    # Preserve an explicitly-supplied-but-empty CA collection: zero policies is
    # itself a finding, so keep [] rather than dropping the key.
    if cps or ('conditionalAccess' in bundle) or ('caPolicies' in bundle):
        out['caPolicies'] = cps

    apps = []
    for a in _val(bundle.get('applications') or bundle.get('appRegistrations')):
        creds = []
        for c in (a.get('passwordCredentials') or []) + (a.get('keyCredentials') or []):
            d = _days_since(c.get('endDateTime'))
            creds.append({'type': 'secret' if 'secret' in str(c) else 'cred',
                          'expired': (d is not None and d < 0),
                          'daysToExpiry': d})
        for c in (a.get('credentials') or []):
            creds.append(c)
        roles_req = a.get('graphAppRoles')
        if roles_req is None:
            roles_req = []  # GUID resolution left to caller; accept pre-resolved
        apps.append({
            'displayName': a.get('displayName', ''),
            'multiTenant': a.get('multiTenant',
                                 str(a.get('signInAudience', '')).startswith(
                                     'AzureADMultipleOrgs')),
            'credentials': creds,
            'graphAppRoles': roles_req,
        })
    if apps:
        out['appRegistrations'] = apps

    sps = []
    for sp in _val(bundle.get('servicePrincipals')):
        sps.append({'displayName': sp.get('displayName', ''),
                    'enabled': sp.get('accountEnabled', True),
                    'riskyGrants': sp.get('riskyGrants', [])})
    if sps:
        out['servicePrincipals'] = sps

    devs = []
    for d in _val(bundle.get('devices')):
        devs.append({'displayName': d.get('displayName', ''),
                     'os': d.get('operatingSystem', d.get('os', '')),
                     'compliant': d.get('isCompliant', d.get('compliant')),
                     'managed': d.get('isManaged', d.get('managed')),
                     'lastSignIn': d.get('approximateLastSignInDateTime',
                                        d.get('lastSignIn'))})
    if devs:
        out['devices'] = devs

    pim = []
    for p in _val(bundle.get('pimAssignments') or bundle.get('roleAssignments')):
        pim.append({'principal': p.get('principal', p.get('principalId', '')),
                    'role': p.get('role', p.get('roleDefinitionId', '')),
                    'assignmentType': p.get('assignmentType', 'permanent'),
                    'privileged': p.get('privileged', True)})
    if pim:
        out['pimAssignments'] = pim

    logs = []
    for l in _val(bundle.get('signInLogs') or bundle.get('signIns')):
        cat = str(l.get('clientAppUsed', l.get('clientApp', ''))).lower()
        legacy = l.get('legacyAuth')
        if legacy is None:
            legacy = cat in ('other clients', 'imap', 'pop', 'smtp',
                             'mapi', 'activesync', 'autodiscover')
        logs.append({'user': l.get('userPrincipalName', l.get('user', '')),
                     'legacyAuth': legacy, 'status': l.get('status', '')})
    if logs:
        out['signInLogs'] = logs

    ss = bundle.get('secureScore') or bundle.get('secureScores')
    if isinstance(ss, dict) and 'value' in ss:
        vals = ss['value']
        ss = vals[0] if vals else None
    if isinstance(ss, dict):
        out['secureScore'] = {'current': ss.get('currentScore', ss.get('current', 0)),
                              'max': ss.get('maxScore', ss.get('max', 0))}

    rus = []
    for ru in _val(bundle.get('riskyUsers')):
        rus.append({'upn': ru.get('userPrincipalName', ru.get('upn', '')),
                    'id': ru.get('id', ''),
                    'riskLevel': ru.get('riskLevel', ru.get('riskState', ''))})
    if rus:
        out['riskyUsers'] = rus

    rss = []
    for rs in _val(bundle.get('riskySignIns') or bundle.get('riskDetections')):
        rss.append({'upn': rs.get('userPrincipalName', rs.get('user', '')),
                    'riskLevel': rs.get('riskLevel', '')})
    if rss:
        out['riskySignIns'] = rss

    grants = []
    for g in _val(bundle.get('oauth2PermissionGrants') or bundle.get('oauth2Grants')):
        grants.append({'clientApp': g.get('clientId', g.get('clientApp', '')),
                       'scopes': g.get('scope', g.get('scopes', '')),
                       'consentType': g.get('consentType', '')})
    if grants:
        out['oauth2Grants'] = grants

    for passthrough in ('adUsers', 'adMeta'):
        if bundle.get(passthrough):
            out[passthrough] = bundle[passthrough]

    return out


def load_json(text):
    """Load a JSON string/obj. If it looks like a Graph bundle, normalize it;
    otherwise assume it is already in the normalized schema."""
    import json as _json
    obj = text if isinstance(text, (dict, list)) else _json.loads(text or '{}')
    if not isinstance(obj, dict):
        raise ValueError('El JSON de identidades debe ser un objeto.')
    graphish = any(k in obj for k in (
        'directoryRoles', 'conditionalAccess', 'applications',
        'servicePrincipals', 'signInLogs', 'signIns', 'mfaRegistration',
        'secureScores'))
    normalized_markers = any(k in obj for k in (
        'users', 'roles', 'caPolicies', 'appRegistrations', 'adUsers'))
    # Normalize when Graph-shaped; if only normalized markers present, trust it.
    return normalize_graph(obj) if graphish or not normalized_markers else obj


_CSV_MAPPERS = {
    'users': lambda row: {
        'upn': row.get('upn') or row.get('userPrincipalName', ''),
        'displayName': row.get('displayName', ''),
        'enabled': str(row.get('enabled', 'true')).lower() not in ('false', '0', 'no'),
        'userType': (row.get('userType') or 'member').lower(),
        'isPrivileged': str(row.get('isPrivileged', '')).lower() in ('true', '1', 'yes'),
        'mfaRegistered': (None if row.get('mfaRegistered', '') == ''
                          else str(row.get('mfaRegistered')).lower() in ('true', '1', 'yes')),
        'lastSignIn': row.get('lastSignIn', ''),
        'pwdNeverExpires': str(row.get('pwdNeverExpires', '')).lower() in ('true', '1', 'yes'),
    },
    'adUsers': lambda row: {
        'sam': row.get('sam') or row.get('sAMAccountName', ''),
        'passwdNotReqd': str(row.get('passwdNotReqd', '')).lower() in ('true', '1', 'yes'),
        'preauthNotReq': str(row.get('preauthNotReq', '')).lower() in ('true', '1', 'yes'),
        'pwdNeverExpires': str(row.get('pwdNeverExpires', '')).lower() in ('true', '1', 'yes'),
        'adminCount': int(row.get('adminCount', 0) or 0),
        'unconstrainedDelegation': str(row.get('unconstrainedDelegation', '')).lower() in ('true', '1', 'yes'),
        'spns': [s for s in (row.get('spns', '') or '').split(';') if s],
    },
}


def load_csv(text: str, kind: str) -> dict:
    """Parse a CSV string into a normalized dataset fragment for ``kind``
    ('users' or 'adUsers'). Returns a dict ready to merge/audit."""
    import csv
    import io
    if kind not in _CSV_MAPPERS:
        raise ValueError(f'CSV no soportado para: {kind!r}')
    reader = csv.DictReader(io.StringIO(text or ''))
    mapper = _CSV_MAPPERS[kind]
    rows = [mapper({(k or '').strip(): (v or '').strip() for k, v in r.items()})
            for r in reader]
    return {kind: rows}


# ── Report rendering ───────────────────────────────────────────────────────────

def render_identity_html(report: dict, generated: str = '') -> str:
    report = report or {}
    findings = report.get('findings', [])
    summary = report.get('summary', {})
    by_scope = report.get('by_scope', {})
    esc = _html_escape

    chips = ''.join(
        f'<span class="chip" style="color:{_SEV_COLOR.get(s, "#888")};'
        f'border-color:{_SEV_COLOR.get(s, "#888")}44">{s}: {summary.get(s, 0)}</span>'
        for s in ('critical', 'high', 'medium', 'low', 'info'))
    scope_chips = ''.join(
        f'<span class="chip" style="color:#00d8ff;border-color:#0a2030">'
        f'{esc(k)}: {v}</span>' for k, v in by_scope.items())

    cards = []
    for f in findings:
        color = _SEV_COLOR.get(f.get('severity', 'info'), '#888')
        aff = ', '.join(esc(a) for a in f.get('affected', [])) or '—'
        fw = ''.join(f'<li>{esc(x)}</li>' for x in f.get('frameworks', []))
        ev = ''.join(f'<li>{esc(x)}</li>' for x in f.get('evidence', []))
        cards.append(f'''
    <div class="card" style="border-left:3px solid {color}">
      <div class="card-h"><span class="sev" style="background:{color}">
        {esc(f.get('severity'))}</span>
        <span class="scope">{esc(f.get('scope'))}</span>{esc(f.get('title'))}</div>
      <div class="meta"><b>Category:</b> {esc(f.get('category'))} &nbsp;·&nbsp;
        <b>Affected:</b> {aff}</div>
      <div class="rem"><b>Remediation:</b> {esc(f.get('remediation'))}</div>
      {('<div class="meta"><b>Evidence:</b></div><ul class="ev">' + ev + '</ul>') if ev else ''}
      {('<div class="meta"><b>Frameworks:</b></div><ul class="ev">' + fw + '</ul>') if fw else ''}
    </div>''')

    body = ''.join(cards) if cards else (
        '<p class="none">No identity findings for the supplied data.</p>')

    return f'''<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>Identity Audit Report</title>
<style>
:root{{--g:#00ff88;--bg:#030604;--bg2:#060c08;--brd:#163019;--txt:#c8ffdc;--mut:#3d8a56}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:'JetBrains Mono',Consolas,monospace;background:var(--bg);color:var(--txt);font-size:13px;line-height:1.6;padding:20px}}
.wrap{{max-width:1000px;margin:0 auto}}
h1{{color:var(--g);font-size:20px;letter-spacing:3px;margin-bottom:4px}}
.sub{{color:var(--mut);font-size:11px;margin-bottom:14px}}
.score{{font-size:40px;font-weight:700;color:var(--g);margin:8px 0}}
.chips{{margin-bottom:8px}}
.chip{{display:inline-block;font-size:11px;padding:2px 9px;margin:0 6px 6px 0;border:1px solid;border-radius:3px}}
.card{{background:var(--bg2);border:1px solid var(--brd);border-radius:4px;padding:12px 14px;margin-bottom:10px}}
.card-h{{font-size:14px;font-weight:700;margin-bottom:6px;display:flex;align-items:center;gap:8px;flex-wrap:wrap}}
.sev{{color:#030604;font-size:10px;font-weight:700;padding:1px 7px;border-radius:3px;text-transform:uppercase}}
.scope{{color:#00d8ff;font-size:10px;border:1px solid #0a2030;padding:1px 6px;border-radius:3px;text-transform:uppercase}}
.meta,.rem{{font-size:12px;margin:3px 0}}.meta b,.rem b{{color:var(--mut)}}
.ev{{margin:4px 0 0 18px;font-size:11px;color:#8acc90}}
.none{{color:var(--mut);padding:20px 0}}
@media print{{body{{background:#fff;color:#111}}.card{{background:#fff}}h1,.score{{color:#1a6e33}}}}
</style></head>
<body><div class="wrap">
  <h1>IDENTITY AUDIT</h1>
  <div class="sub">404x9-evil-kit · scope: {esc(report.get('source', ''))} · {esc(generated)}</div>
  <div class="score">{esc(report.get('score', 0))}<span style="font-size:16px;color:var(--mut)">/100</span></div>
  <div class="chips">{chips}</div>
  <div class="chips">{scope_chips}</div>
  {body}
</div></body></html>'''

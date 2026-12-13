"""
audit_panel.py — Defensive posture, configuration audit and asset inventory
for the 404x9-evil-kit server.

This module is intentionally dependency-free (stdlib only) and side-effect free:
it turns the *already parsed* output of the existing collectors (NetExec, and
anything that follows the same parsed schema) into actionable, defensive
findings — misconfigurations, a hardening checklist and a consolidated asset
inventory. It performs no network or subprocess activity, which makes it fully
unit-testable with fictitious data.

Primary input schema is the dict returned by
``modules.netexec_panel.parse_netexec_output`` — i.e. a mapping with the keys
``hosts``, ``shares``, ``credentials``, ``users``, ``groups``, ``indicators``,
``findings`` and ``errors``.
"""

from __future__ import annotations

import re

# ── Severity model ──────────────────────────────────────────────────────────
SEVERITY_ORDER = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
_SEVERITY_WEIGHT = {'critical': 40, 'high': 20, 'medium': 10, 'low': 4, 'info': 0}


def _truthy(value) -> bool | None:
    v = str(value or '').strip().lower()
    if v in {'true', 'yes', '1', 'enabled', 'required'}:
        return True
    if v in {'false', 'no', '0', 'disabled', 'not required'}:
        return False
    return None


def _new_finding(fid, title, severity, category, remediation, references):
    return {
        'id': fid,
        'title': title,
        'severity': severity,
        'category': category,
        'hosts': [],
        'evidence': [],
        'remediation': remediation,
        'references': list(references),
    }


# ── Configuration-audit rules ─────────────────────────────────────────────────
# Each rule derives a defensive finding from the parsed structure. Rules are
# deliberately conservative: they only fire on evidence already present in the
# parsed output, so they never invent exposure that the collector did not see.

def build_posture(parsed: dict) -> dict:
    """Turn one parsed collector result into a defensive-posture report.

    Returns ``{'findings': [...], 'summary': {...}, 'score': int}`` where each
    finding is deduplicated per rule and carries the affected hosts, evidence
    lines, a remediation note and references.
    """
    parsed = parsed or {}
    findings: dict[str, dict] = {}

    def ensure(fid, title, severity, category, remediation, references):
        if fid not in findings:
            findings[fid] = _new_finding(fid, title, severity, category,
                                         remediation, references)
        return findings[fid]

    def add_host(finding, host):
        if host and host not in finding['hosts']:
            finding['hosts'].append(host)

    def add_evidence(finding, line):
        line = (line or '').strip()
        if line and line not in finding['evidence'] and len(finding['evidence']) < 25:
            finding['evidence'].append(line)

    # ── Host-level SMB hardening (signing / SMBv1) ──
    for host in parsed.get('hosts', []):
        target = host.get('target') or host.get('ip') or host.get('host') or ''
        if _truthy(host.get('signing')) is False:
            f = ensure(
                'smb-signing-disabled',
                'SMB signing disabled (NTLM relay exposure)',
                'high', 'smb-hardening',
                'Enforce SMB signing on all hosts. On Windows set '
                '"Microsoft network server: Digitally sign communications '
                '(always)" = Enabled via GPO; on domain controllers it is '
                'required by default — verify it has not been downgraded.',
                ['https://learn.microsoft.com/windows/security/'
                 'threat-protection/security-policy-settings/'
                 'microsoft-network-server-digitally-sign-communications-always'],
            )
            add_host(f, target)
            add_evidence(f, host.get('line', ''))
        if _truthy(host.get('smbv1')) is True:
            f = ensure(
                'smbv1-enabled',
                'SMBv1 protocol enabled (deprecated, wormable)',
                'high', 'smb-hardening',
                'Disable SMBv1 everywhere. On Windows: '
                'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol. '
                'SMBv1 is required by no supported Windows release.',
                ['https://learn.microsoft.com/windows-server/storage/'
                 'file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3'],
            )
            add_host(f, target)
            add_evidence(f, host.get('line', ''))

    # ── Share-level exposure (world/authenticated-writable shares) ──
    for sh in parsed.get('shares', []):
        perm = str(sh.get('permission', '')).upper()
        target = sh.get('target') or sh.get('ip') or ''
        if re.search(r'\b(?:WRITE|FULL|CHANGE)\b', perm):
            f = ensure(
                'writable-share',
                'Writable SMB share exposed to the session account',
                'medium', 'access-control',
                'Review share and NTFS ACLs. Remove WRITE/CHANGE/FULL for '
                'low-privilege and anonymous principals; apply least privilege '
                'and enable access-based enumeration.',
                [],
            )
            add_host(f, target)
            add_evidence(f, f"{sh.get('share', '?')} [{perm}] @ {target}".strip())

    # ── Indicator-driven findings (admin access, etc.) ──
    for ind in parsed.get('indicators', []):
        label = str(ind.get('label', ''))
        host = ind.get('host', '')
        sev = {'crit': 'critical', 'warn': 'medium'}.get(
            str(ind.get('severity', '')).lower(), 'info')
        if label.lower().startswith('admin access'):
            f = ensure(
                'admin-access-obtained',
                'Administrative access obtained with supplied credentials',
                'critical', 'privilege',
                'Treat the account as compromised: rotate its password, review '
                'its group memberships against least privilege, and audit for '
                'lateral-movement artefacts from the affected hosts.',
                [],
            )
            add_host(f, host)
            add_evidence(f, ind.get('line', ''))
        elif 'signing disabled' in label.lower():
            # Already covered by host loop; keep as reinforcing evidence only.
            f = findings.get('smb-signing-disabled')
            if f:
                add_host(f, host)
                add_evidence(f, ind.get('line', ''))

    # ── Text-level Kerberos weaknesses (AS-REP / Kerberoast) ──
    for bucket in ('findings', 'unparsed', 'credentials'):
        for item in parsed.get(bucket, []):
            line = str(item.get('line', '') or item.get('message', ''))
            low = line.lower()
            if re.search(r'asreproast|\$krb5asrep\$', low):
                f = ensure(
                    'asrep-roastable',
                    'AS-REP roastable account(s) (no Kerberos pre-auth)',
                    'high', 'kerberos',
                    'Enable Kerberos pre-authentication on every account '
                    '(disable "Do not require Kerberos preauthentication"). '
                    'Ensure affected accounts use long, random passwords.',
                    [],
                )
                add_evidence(f, line)
            if re.search(r'kerberoast|\$krb5tgs\$', low):
                f = ensure(
                    'kerberoastable',
                    'Kerberoastable service account(s) detected',
                    'high', 'kerberos',
                    'Use (group) Managed Service Accounts, or set 25+ char '
                    'random passwords on SPN-bearing accounts, and remove '
                    'unnecessary SPNs.',
                    [],
                )
                add_evidence(f, line)

    finding_list = sorted(
        findings.values(),
        key=lambda f: (SEVERITY_ORDER.get(f['severity'], 9), f['id']),
    )
    summary = {sev: 0 for sev in SEVERITY_ORDER}
    for f in finding_list:
        summary[f['severity']] = summary.get(f['severity'], 0) + 1
    summary['total'] = len(finding_list)

    return {
        'findings': finding_list,
        'summary': summary,
        'score': posture_score(finding_list),
    }


def posture_score(findings: list) -> int:
    """A 0–100 hardening score (100 = no findings)."""
    score = 100
    for f in findings:
        score -= _SEVERITY_WEIGHT.get(f.get('severity', 'info'), 0)
    return max(0, min(100, score))


# ── Consolidated asset inventory ───────────────────────────────────────────────

def _html_escape(s) -> str:
    return (str('' if s is None else s)
            .replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            .replace('"', '&quot;'))


_SEV_COLOR = {
    'critical': '#ff4f4f', 'high': '#ff9f3f', 'medium': '#f5c542',
    'low': '#4da6ff', 'info': '#3d8a56',
}


def render_posture_html(report: dict, title: str = 'Defensive Posture Report',
                        generated: str = '') -> str:
    """Render a posture report (from :func:`build_posture`) as a standalone,
    self-contained HTML document in the toolkit's dark theme. Pure/no-IO so it
    can be unit-tested; the server simply wraps it in a Response."""
    report = report or {}
    findings = report.get('findings', [])
    summary = report.get('summary', {})
    score = report.get('score', 100)
    esc = _html_escape

    chips = ''.join(
        f'<span class="chip" style="color:{_SEV_COLOR.get(s, "#888")};'
        f'border-color:{_SEV_COLOR.get(s, "#888")}44">{esc(s)}: '
        f'{summary.get(s, 0)}</span>'
        for s in ('critical', 'high', 'medium', 'low', 'info')
    )

    cards = []
    for f in findings:
        color = _SEV_COLOR.get(f.get('severity', 'info'), '#888')
        hosts = ', '.join(esc(h) for h in f.get('hosts', [])) or '—'
        evidence = ''.join(f'<li>{esc(e)}</li>' for e in f.get('evidence', []))
        refs = ''.join(
            f'<a href="{esc(r)}">{esc(r)}</a><br>' for r in f.get('references', []))
        cards.append(f'''
    <div class="card" style="border-left:3px solid {color}">
      <div class="card-h"><span class="sev" style="background:{color}">
        {esc(f.get('severity', ''))}</span>{esc(f.get('title', ''))}</div>
      <div class="meta"><b>Category:</b> {esc(f.get('category', ''))} &nbsp;·&nbsp;
        <b>Hosts:</b> {hosts}</div>
      <div class="rem"><b>Remediation:</b> {esc(f.get('remediation', ''))}</div>
      {('<ul class="ev">' + evidence + '</ul>') if evidence else ''}
      {('<div class="refs">' + refs + '</div>') if refs else ''}
    </div>''')

    body = ''.join(cards) if cards else (
        '<p class="none">No defensive findings — nothing matched the audit '
        'rules in the supplied data.</p>')

    return f'''<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>{esc(title)}</title>
<style>
:root{{--g:#00ff88;--bg:#030604;--bg2:#060c08;--brd:#163019;--txt:#c8ffdc;--mut:#3d8a56}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:'JetBrains Mono',Consolas,monospace;background:var(--bg);color:var(--txt);font-size:13px;line-height:1.6;padding:20px}}
.wrap{{max-width:1000px;margin:0 auto}}
h1{{color:var(--g);font-size:20px;letter-spacing:3px;margin-bottom:4px}}
.sub{{color:var(--mut);font-size:11px;letter-spacing:1px;margin-bottom:16px}}
.score{{font-size:40px;font-weight:700;color:var(--g);margin:8px 0}}
.chips{{margin-bottom:18px}}
.chip{{display:inline-block;font-size:11px;padding:2px 9px;margin:0 6px 6px 0;border:1px solid;border-radius:3px}}
.card{{background:var(--bg2);border:1px solid var(--brd);border-radius:4px;padding:12px 14px;margin-bottom:10px}}
.card-h{{font-size:14px;font-weight:700;margin-bottom:6px;display:flex;align-items:center;gap:8px;flex-wrap:wrap}}
.sev{{color:#030604;font-size:10px;font-weight:700;padding:1px 7px;border-radius:3px;text-transform:uppercase;letter-spacing:1px}}
.meta,.rem{{font-size:12px;color:var(--txt);margin:3px 0}}
.meta b,.rem b{{color:var(--mut)}}
.ev{{margin:6px 0 0 18px;font-size:11px;color:#8acc90}}
.refs{{margin-top:6px;font-size:11px}}.refs a{{color:#00d8ff;word-break:break-all}}
.none{{color:var(--mut);padding:20px 0}}
@media print{{body{{background:#fff;color:#111}}.card{{background:#fff}}h1,.score{{color:#1a6e33}}}}
</style></head>
<body><div class="wrap">
  <h1>DEFENSIVE POSTURE</h1>
  <div class="sub">404x9-evil-kit · {esc(generated)}</div>
  <div class="score">{esc(score)}<span style="font-size:16px;color:var(--mut)">/100</span></div>
  <div class="chips">{chips}</div>
  {body}
</div></body></html>'''


def build_inventory(runs: list) -> dict:
    """Merge several parsed collector results into one deduplicated inventory.

    ``runs`` is a list of parsed dicts. Hosts are keyed by IP/target, shares by
    (target, share), credentials by (identity, secret), users by (target, user).
    """
    hosts: dict[str, dict] = {}
    shares: dict[tuple, dict] = {}
    creds: dict[tuple, dict] = {}
    users: dict[tuple, dict] = {}
    domains: set[str] = set()

    for parsed in runs or []:
        parsed = parsed or {}
        for h in parsed.get('hosts', []):
            key = h.get('target') or h.get('ip') or h.get('host') or ''
            if not key:
                continue
            entry = hosts.setdefault(key, {
                'ip': key, 'name': '', 'domain': '',
                'signing': '', 'smbv1': '', 'protocols': set(),
            })
            entry['name'] = entry['name'] or h.get('name', '')
            entry['domain'] = entry['domain'] or h.get('domain', '')
            entry['signing'] = entry['signing'] or h.get('signing', '')
            entry['smbv1'] = entry['smbv1'] or h.get('smbv1', '')
            if h.get('protocol'):
                entry['protocols'].add(h['protocol'])
            if h.get('domain'):
                domains.add(h['domain'])

        for sh in parsed.get('shares', []):
            key = (sh.get('target', ''), sh.get('share', ''))
            shares.setdefault(key, {
                'target': sh.get('target', ''),
                'share': sh.get('share', ''),
                'permission': sh.get('permission', ''),
                'comment': sh.get('comment', ''),
            })

        for c in parsed.get('credentials', []):
            key = (c.get('identity', ''), c.get('secret', ''))
            entry = creds.setdefault(key, {
                'identity': c.get('identity', ''),
                'secret': c.get('secret', ''),
                'admin': False,
                'hosts': set(),
            })
            entry['admin'] = entry['admin'] or bool(c.get('admin'))
            if c.get('target'):
                entry['hosts'].add(c['target'])

        for u in parsed.get('users', []):
            key = (u.get('target', ''), u.get('user', ''))
            users.setdefault(key, {
                'target': u.get('target', ''),
                'user': u.get('user', ''),
                'detail': u.get('detail', ''),
            })

    # Freeze sets into sorted lists for JSON serialisation.
    host_list = []
    for h in hosts.values():
        h = dict(h)
        h['protocols'] = sorted(h['protocols'])
        host_list.append(h)
    host_list.sort(key=lambda x: x['ip'])

    cred_list = []
    for c in creds.values():
        c = dict(c)
        c['hosts'] = sorted(c['hosts'])
        cred_list.append(c)
    cred_list.sort(key=lambda x: (not x['admin'], x['identity']))

    return {
        'hosts': host_list,
        'shares': sorted(shares.values(), key=lambda x: (x['target'], x['share'])),
        'credentials': cred_list,
        'users': sorted(users.values(), key=lambda x: (x['target'], x['user'])),
        'domains': sorted(d for d in domains if d),
        'summary': {
            'hosts': len(host_list),
            'shares': len(shares),
            'credentials': len(cred_list),
            'admin_credentials': sum(1 for c in cred_list if c['admin']),
            'users': len(users),
            'domains': len([d for d in domains if d]),
        },
    }


# ── Inventory diff (two sweeps → what changed) ──────────────────────────────────

def _writable(perm: str) -> bool:
    return bool(re.search(r'\b(?:WRITE|FULL|CHANGE)\b', str(perm or '').upper()))


def diff_inventory(old: dict, new: dict) -> dict:
    """Compare two :func:`build_inventory` results and report what changed
    between an earlier and a later sweep: new/removed hosts, newly-appeared
    credentials, and shares that became writable (a privilege-relevant drift)."""
    old = old or {}
    new = new or {}

    old_hosts = {h['ip'] for h in old.get('hosts', [])}
    new_hosts = {h['ip'] for h in new.get('hosts', [])}

    def share_map(inv):
        return {(s.get('target', ''), s.get('share', '')): s.get('permission', '')
                for s in inv.get('shares', [])}
    om, nm = share_map(old), share_map(new)

    became_writable = [
        {'target': k[0], 'share': k[1], 'permission': nm[k]}
        for k in nm
        if _writable(nm[k]) and not _writable(om.get(k, ''))
    ]

    def cred_key(c):
        return (c.get('identity', ''), c.get('secret', ''))
    old_creds = {cred_key(c) for c in old.get('credentials', [])}
    new_creds = [c for c in new.get('credentials', []) if cred_key(c) not in old_creds]

    return {
        'new_hosts': sorted(new_hosts - old_hosts),
        'removed_hosts': sorted(old_hosts - new_hosts),
        'shares_became_writable': became_writable,
        'new_credentials': new_creds,
        'summary': {
            'new_hosts': len(new_hosts - old_hosts),
            'removed_hosts': len(old_hosts - new_hosts),
            'shares_became_writable': len(became_writable),
            'new_credentials': len(new_creds),
        },
    }


# ── Historical comparison of two audit reports ──────────────────────────────────

def diff_reports(old: dict, new: dict) -> dict:
    """Compare two audit reports (posture / identity / m365 — anything with a
    'findings' list of dicts carrying 'id'). Returns which findings are newly
    introduced, which were resolved, which persist, and the score delta."""
    old = old or {}
    new = new or {}

    def index(rep):
        idx = {}
        for f in rep.get('findings', []):
            idx[f.get('id')] = f
        return idx

    oi, ni = index(old), index(new)
    new_ids = [i for i in ni if i not in oi]
    resolved_ids = [i for i in oi if i not in ni]
    persistent_ids = [i for i in ni if i in oi]

    def pick(idx, ids):
        return [{'id': i, 'title': idx[i].get('title', ''),
                 'severity': idx[i].get('severity', ''),
                 'scope': idx[i].get('scope', '')} for i in ids]

    old_score = old.get('score')
    new_score = new.get('score')
    delta = (new_score - old_score
             if isinstance(old_score, (int, float)) and isinstance(new_score, (int, float))
             else None)

    return {
        'new_findings': pick(ni, new_ids),
        'resolved_findings': pick(oi, resolved_ids),
        'persistent_findings': pick(ni, persistent_ids),
        'score_old': old_score,
        'score_new': new_score,
        'score_delta': delta,
        'summary': {
            'new': len(new_ids),
            'resolved': len(resolved_ids),
            'persistent': len(persistent_ids),
        },
    }

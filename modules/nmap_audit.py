"""
nmap_audit.py — Defensive configuration audit from Nmap output.

Parses Nmap *normal* output text (``nmap -sV`` style) and flags exposed/risky
services as defensive findings (plaintext protocols, legacy/again-wormable
services, remote-management surfaces, obsolete TLS when ssl-enum-ciphers is
present). Pure/stdlib, no network — fully testable with fictitious scans.
"""

from __future__ import annotations

import re

from modules.audit_panel import SEVERITY_ORDER, posture_score

# port (or service keyword) → (id, title, severity, remediation)
_RISKY = {
    21:   ('nmap-ftp', 'FTP exposed (cleartext credentials)', 'medium',
           'Replace FTP with SFTP/FTPS; disable anonymous access; restrict by firewall.'),
    23:   ('nmap-telnet', 'Telnet exposed (cleartext, no integrity)', 'high',
           'Disable Telnet and use SSH. Block port 23 at the perimeter.'),
    69:   ('nmap-tftp', 'TFTP exposed (no authentication)', 'high',
           'Disable TFTP or restrict strictly; it has no authentication.'),
    135:  ('nmap-msrpc', 'MS-RPC endpoint mapper exposed', 'medium',
           'Restrict RPC/DCOM exposure to management networks only.'),
    139:  ('nmap-netbios', 'NetBIOS session service exposed', 'medium',
           'Disable NetBIOS over TCP/IP; expose SMB only where required.'),
    445:  ('nmap-smb', 'SMB (445) exposed', 'medium',
           'Restrict SMB to internal/management networks, require SMB signing and '
           'disable SMBv1.'),
    512:  ('nmap-rexec', 'r-services (rexec/rlogin/rsh) exposed', 'high',
           'Disable the legacy r-services; use SSH.'),
    1433: ('nmap-mssql', 'Microsoft SQL Server exposed', 'medium',
           'Do not expose database ports to untrusted networks; enforce TLS and '
           'strong auth.'),
    3306: ('nmap-mysql', 'MySQL/MariaDB exposed', 'medium',
           'Restrict database ports to app tiers; require TLS and strong auth.'),
    3389: ('nmap-rdp', 'RDP exposed', 'high',
           'Require Network Level Authentication, place RDP behind a gateway/VPN, '
           'and enforce MFA.'),
    5900: ('nmap-vnc', 'VNC exposed', 'high',
           'Avoid exposing VNC; tunnel over SSH/VPN and require strong auth.'),
}

_RISKY_SERVICE = {
    'telnet': 23, 'ftp': 21, 'tftp': 69, 'microsoft-ds': 445, 'netbios-ssn': 139,
    'ms-wbt-server': 3389, 'rdp': 3389, 'vnc': 5900, 'ms-sql-s': 1433,
    'mysql': 3306, 'exec': 512, 'login': 513, 'shell': 514,
}

_HOST_RE = re.compile(r'Nmap scan report for\s+(?P<host>.+)')
_PORT_RE = re.compile(r'^(?P<port>\d{1,5})/(?P<proto>tcp|udp)\s+open\s+(?P<svc>\S+)?\s*(?P<ver>.*)$')
_OBSOLETE_TLS_RE = re.compile(r'\b(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1)\b')


def audit_nmap(raw: str) -> dict:
    """Parse Nmap normal output and return a defensive findings report."""
    findings: dict[str, dict] = {}
    hosts: list[str] = []
    current = '?'

    def add(fid, title, sev, remediation, host, evidence):
        f = findings.get(fid)
        if f is None:
            f = {'id': fid, 'title': title, 'severity': sev,
                 'category': 'exposed-service', 'remediation': remediation,
                 'hosts': [], 'evidence': []}
            findings[fid] = f
        if host and host not in f['hosts']:
            f['hosts'].append(host)
        if evidence and evidence not in f['evidence'] and len(f['evidence']) < 30:
            f['evidence'].append(evidence)

    for line in str(raw or '').splitlines():
        line = line.strip()
        hm = _HOST_RE.search(line)
        if hm:
            current = hm.group('host').strip()
            if current not in hosts:
                hosts.append(current)
            continue
        if _OBSOLETE_TLS_RE.search(line):
            add('nmap-obsolete-tls', 'Obsolete TLS/SSL protocol offered', 'high',
                'Disable SSLv2/SSLv3/TLS 1.0/1.1; offer only TLS 1.2+ with strong '
                'cipher suites.', current, line[:160])
        pm = _PORT_RE.match(line)
        if not pm:
            continue
        port = int(pm.group('port'))
        svc = (pm.group('svc') or '').lower()
        ver = (pm.group('ver') or '').strip()
        rule = _RISKY.get(port) or _RISKY.get(_RISKY_SERVICE.get(svc, -1))
        if rule:
            fid, title, sev, rem = rule
            add(fid, title, sev, rem, current,
                f'{port}/{pm.group("proto")} {svc} {ver}'.strip())
        if svc == 'ftp' and re.search(r'anonymous', ver, re.I):
            add('nmap-ftp-anon', 'Anonymous FTP access allowed', 'high',
                'Disable anonymous FTP; migrate to SFTP/FTPS.', current, line[:160])

    finding_list = sorted(findings.values(),
                          key=lambda f: (SEVERITY_ORDER.get(f['severity'], 9), f['id']))
    summary = {sev: 0 for sev in SEVERITY_ORDER}
    for f in finding_list:
        summary[f['severity']] = summary.get(f['severity'], 0) + 1
    summary['total'] = len(finding_list)
    summary['hosts'] = len(hosts)

    return {'findings': finding_list, 'summary': summary,
            'score': posture_score(finding_list), 'hosts': hosts}

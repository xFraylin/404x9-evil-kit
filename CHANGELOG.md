# Changelog

All notable changes to **404x9-evil-kit** are documented here.
Format based on [Keep a Changelog](https://keepachangelog.com/); the project is
local-use tooling, so entries are grouped by theme rather than SemVer releases.

## [Unreleased]

### Added — DEFENSE module (blue-team, offline-first)

- **Posture audit** from NetExec/NXC output (`modules/audit_panel.py`): hardening
  findings, asset inventory, inventory diffing, environment diagnostics.
- **Service audit** from Nmap output (`modules/nmap_audit.py`): risky/exposed
  services, anonymous FTP, obsolete TLS.
- **Identity audit** (`modules/identity_audit.py`) for Active Directory, Microsoft
  Entra ID, Entra Domain Services and hybrid: users, roles, MFA, Conditional
  Access/CAE, App Registrations, service principals, devices, PIM, sign-in logs,
  Identity Secure Score, **Entra ID Protection** (risky users/sign-ins),
  **OAuth consent grants** (illicit consent) and **hybrid cross-checks**.
  Offline CSV/JSON import, plus an authorized **read-only Microsoft Graph** pull
  (`modules/graph_connect.py`) with least-privilege `*.Read` scopes — the access
  token is used only for the request and **never stored**.
- **Microsoft 365 workload audit** (`modules/m365_audit.py`): Intune, Microsoft
  Defender for Endpoint, Purview, Exchange Online, tenant security, **Microsoft
  Teams, SharePoint Online, OneDrive for Business, Defender for Office 365,
  Defender for Cloud Apps and Power Platform**.
- **CIS control references** on findings (CIS Microsoft 365 Foundations), surfaced
  in the UI, HTML report, CSV, SARIF and OSCAL exports.
- **Coverage model**: every report distinguishes *evaluated* controls from those
  *not verified* for lack of data, permission or license (`evaluated` /
  `not_evaluated` / `coverage`), shown in the UI and reports.
- **Capability / license matrix** (`modules/audit_capabilities.py`,
  `/api/defense/capabilities`): per area, offline/live support, read-only Graph
  scope and the tenant license/plan required.
- **Historical comparison**: snapshot store (findings/score only — **no tokens or
  secrets**) and `diff_reports` (new / resolved / persistent findings, score
  delta), wired through `/api/audit/snapshots` and `/api/audit/diff-reports`.
- **Professional report export**: HTML, **PDF**, **DOCX**, CSV, JSON, plus GRC
  interchange **SARIF 2.1.0** and **OSCAL assessment-results**
  (`modules/report_formats.py`).
  - PDF uses **WeasyPrint** for full HTML/CSS fidelity when its native libraries
    are present, and falls back to a pure-Python **fpdf2** renderer
    (`modules/pdf_export.py`) so PDF export works on Windows and on Linux hosts
    without GTK.
- UI integrated into the existing panel as **DEFENSE → AUDIT / IDENTITY** with
  tabs POSTURE · IDENTITY · M365 · NMAP · INVENTORY · DIFF · HISTORY ·
  DIAGNOSTICS, injected from `static/audit.js` + `static/app-core.js` +
  `static/audit.css` (two include lines in `index.html`; its body is untouched).

### Changed / hardened

- Local-first security posture (unchanged by design: **no login**, single-user):
  CORS limited to loopback origins; `before_request` Host-header guard against
  DNS-rebinding (public phishing/capture routes exempt; `X9_ALLOW_ANY_HOST=1`
  override); server binds `127.0.0.1` by default (`X9_BIND`).
- MSSQL dangerous-statement guard (confirmation required) on `/api/mssql/*`.
- Atomic JSON state writes; finished job queues reaped after 5 min.
- `netexec_panel` / `mssql_panel`: `from __future__ import annotations`,
  deduplicated exec handling, fixed `--rid-brute` argument assembly.

### Dependencies / tooling

- `requirements.txt` version-bounded (`flask`, `flask-cors`, `flask-sock`).
- `requirements-dev.txt` (ruff, pytest); optional report extras
  (`weasyprint`, `python-docx`, `fpdf2`) are imported lazily and degrade
  gracefully when absent.
- `tests/` unit suite (stdlib `unittest`); verified min. Python **3.9**.

### Security constraints honored

- Microsoft integrations are **read-only, least-privilege, official auth**.
- **No tokens, credentials or sensitive data persisted** (snapshots store
  findings only); all testing uses **fictitious data**.
- Sensitive files untracked without local deletion (`data/state.json`,
  `__pycache__/`, `.claude/settings.local.json`).

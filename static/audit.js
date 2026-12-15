/* 404x9-evil-kit — DEFENSE module UI (blue-team, offline-first).
 *
 * Runtime-injected (no edits to the index.html body): appends one sidebar entry
 * + one content panel, reusing global nav (sw), inner-tabs (stab) and the shared
 * window.X9 layer. Tabs:
 *   POSTURE · IDENTITY · M365 · NMAP · INVENTORY · DIFF · HISTORY · DIAGNOSTICS
 *
 * Reports export to HTML / PDF / DOCX / CSV / JSON. Live Microsoft Graph pull is
 * read-only and the token is never stored.
 */
(function () {
  'use strict';

  function $(id) { return document.getElementById(id); }
  function esc(s) { return window.X9 ? window.X9.esc(s) : String(s == null ? '' : s); }
  function api(p, b) { return window.X9.api(p, b); }
  function setMsg(id, t, ok) { var el = $(id); if (el) { el.textContent = t || ''; el.style.color = ok === false ? 'var(--red)' : 'var(--mut)'; } }

  var SEVS = ['critical', 'high', 'medium', 'low', 'info'];
  var lastRep = {};           // area -> report object
  var lastSrc = {};           // area -> { reportUrl, body }
  var lastArea = null;

  function chips(summary) {
    return SEVS.map(function (k) {
      return '<span class="aud-chip aud-sev-' + k + '">' + k + ': ' + ((summary && summary[k]) || 0) + '</span>';
    }).join('');
  }

  function renderCards(findings) {
    if (!findings || !findings.length) return '<p class="aud-hint">Sin hallazgos para los datos dados.</p>';
    return findings.map(function (f) {
      var who = (f.affected || f.hosts || []).map(esc).join(', ') || '—';
      var ev = (f.evidence || []).map(function (e) { return '<li>' + esc(e) + '</li>'; }).join('');
      var fw = (f.frameworks || []).map(function (e) { return '<li>' + esc(e) + '</li>'; }).join('');
      var scope = f.scope ? '<span class="aud-scope">' + esc(f.scope) + '</span>' : '';
      var lic = f.license ? ' · <b>Licencia:</b> ' + esc(f.license) : '';
      var cis = f.cis ? '<div class="aud-meta"><b>CIS:</b> ' + esc(f.cis) + '</div>' : '';
      return '<div class="aud-card aud-sev-' + esc(f.severity) + '">' +
        '<div class="aud-card-h"><span class="aud-sev" style="background:currentColor">' +
        '<span style="color:var(--bg)">' + esc(f.severity) + '</span></span>' + scope + esc(f.title) + '</div>' +
        '<div class="aud-meta"><b>Categoría:</b> ' + esc(f.category) +
        ' · <b>' + (f.affected ? 'Afectados' : 'Hosts') + ':</b> ' + who + lic + '</div>' +
        '<div class="aud-rem"><b>Remediación:</b> ' + esc(f.remediation) + '</div>' + cis +
        (ev ? '<div class="aud-meta"><b>Evidencia:</b></div><ul class="aud-ev">' + ev + '</ul>' : '') +
        (fw ? '<div class="aud-meta"><b>Frameworks:</b></div><ul class="aud-ev">' + fw + '</ul>' : '') +
        '</div>';
    }).join('');
  }

  function renderReport(report, opts) {
    opts = opts || {};
    var html = '<div class="aud-score-wrap"><div class="aud-score">' + esc(report.score) +
      '<small>/100</small></div><div class="aud-chips">' + chips(report.summary) + '</div></div>';
    if (opts.byScope && report.by_scope) {
      html += '<div class="aud-chips" style="margin-bottom:6px">' + Object.keys(report.by_scope).map(function (k) {
        return '<span class="aud-chip aud-sev-info">' + esc(k) + ': ' + report.by_scope[k] + '</span>';
      }).join('') + '</div>';
    }
    if (report.licenses && report.licenses.length) {
      html += '<div class="aud-hint">Licencias implicadas: <b>' + report.licenses.map(esc).join(' · ') + '</b></div>';
    }
    var notEval = (report.coverage || []).filter(function (c) { return c.status !== 'evaluated'; });
    if (notEval.length) {
      html += '<div class="aud-cov"><b>No verificado (' + notEval.length + ')</b> — por falta de datos, permisos o licencia:<ul>' +
        notEval.map(function (c) { return '<li>' + esc(c.area) + (c.reason ? ' — ' + esc(c.reason) : '') + '</li>'; }).join('') + '</ul></div>';
    }
    html += renderCards(report.findings);
    return html;
  }

  function exportBar(area) {
    return '<div class="row aud-exp" data-area="' + area + '" style="margin-top:8px">' +
      '<button class="kbtn" data-exp="html">HTML</button>' +
      '<button class="kbtn" data-exp="pdf">PDF</button>' +
      '<button class="kbtn" data-exp="docx">DOCX</button>' +
      '<button class="kbtn" data-exp="csv">CSV</button>' +
      '<button class="kbtn" data-exp="json">JSON</button>' +
      '<button class="kbtn" data-exp="sarif">SARIF</button>' +
      '<button class="kbtn" data-exp="oscal">OSCAL</button>' +
      '<button class="kbtn" data-exp="snapshot" title="Guardar baseline">★ SNAPSHOT</button></div>';
  }

  function blobDownload(url, body, filename) {
    return fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
      .then(function (r) { if (!r.ok) return r.json().then(function (j) { throw new Error(j.error || ('HTTP ' + r.status)); }); return r.blob(); })
      .then(function (b) { var a = document.createElement('a'); a.href = URL.createObjectURL(b); a.download = filename; a.click(); });
  }

  function doExport(area, kind) {
    var rep = lastRep[area], src = lastSrc[area];
    if (!rep || !src) return alert('Ejecuta un análisis en esta pestaña primero.');
    if (kind === 'html') return api(src.reportUrl, src.body).then(function (html) { var w = window.open('', '_blank'); if (w) { w.document.write(html); w.document.close(); } });
    if (kind === 'pdf' || kind === 'docx') {
      return api(src.reportUrl, src.body).then(function (html) {
        return blobDownload('/api/report/' + kind, { html: html, title: area.toUpperCase() + ' REPORT', report: rep }, area + '.' + kind);
      }).catch(function (e) { alert('Export ' + kind + ': ' + e.message); });
    }
    if (kind === 'csv') return blobDownload('/api/audit/export', { format: 'csv', kind: area, payload: { findings: rep.findings } }, area + '.csv').catch(function (e) { alert(e.message); });
    if (kind === 'json') return blobDownload('/api/audit/export', { format: 'json', kind: area, payload: rep }, area + '.json').catch(function (e) { alert(e.message); });
    if (kind === 'sarif') return blobDownload('/api/audit/export', { format: 'sarif', kind: area, payload: rep }, area + '.sarif').catch(function (e) { alert(e.message); });
    if (kind === 'oscal') return blobDownload('/api/audit/export', { format: 'oscal', kind: area, payload: rep }, area + '.oscal.json').catch(function (e) { alert(e.message); });
    if (kind === 'snapshot') {
      var label = prompt('Etiqueta para el snapshot (baseline):', area + ' ' + new Date().toISOString().slice(0, 10));
      if (label == null) return;
      return api('/api/audit/snapshots', { report: rep, kind: area, label: label }).then(function () { if ($('hist-list')) loadSnapshots(); alert('Snapshot guardado.'); });
    }
  }

  function record(area, report, reportUrl, body) {
    lastRep[area] = report; lastSrc[area] = { reportUrl: reportUrl, body: body }; lastArea = area;
  }

  // ── demo fixtures (fictitious) ──
  var DEMO_NXC = [
    'SMB 10.10.0.5 445 DC01 [*] Windows 10.0 Build 17763 x64 (name:DC01) (domain:lab.local) (signing:False) (SMBv1:True)',
    'SMB 10.10.0.5 445 DC01 [+] lab.local\\admin:Summer2026! (Pwn3d!)',
    'SMB 10.10.0.5 445 DC01 ADMIN$ READ,WRITE',
    'SMB 10.10.0.6 445 FS01 [*] Windows Server 2019 (name:FS01) (domain:lab.local) (signing:True) (SMBv1:False)'
  ].join('\n');

  var DEMO_IDENTITY = JSON.stringify({
    source: 'hybrid', tenant: 'contoso.onmicrosoft.com',
    users: [{ upn: 'ceo@contoso.com', isPrivileged: true, mfaRegistered: false, userType: 'member', enabled: true, onPremSync: true }],
    roles: [{ name: 'Global Administrator', privileged: true, members: ['a', 'b', 'c', 'd', 'e', 'f'] }],
    caPolicies: [{ name: 'baseline', state: 'reportOnly', requiresMfa: true, targetsAdmins: true }],
    appRegistrations: [{ displayName: 'LegacyConnector', multiTenant: true, graphAppRoles: ['RoleManagement.ReadWrite.Directory'], credentials: [{ daysToExpiry: 400 }] }],
    oauth2Grants: [{ clientApp: 'ShadyApp', scopes: 'Directory.ReadWrite.All', consentType: 'AllPrincipals' }],
    riskyUsers: [{ upn: 'ceo@contoso.com', riskLevel: 'high' }],
    signInLogs: [{ user: 'svc@contoso.com', legacyAuth: true }],
    secureScore: { current: 30, max: 100 },
    adUsers: [{ sam: 'svc_sql', preauthNotReq: true, adminCount: 1, spns: ['MSSQL/sql01'] }],
    adMeta: { krbtgtPwdAgeDays: 400, machineAccountQuota: 10 }
  }, null, 2);

  var DEMO_M365 = JSON.stringify({
    source: 'm365',
    intune: { compliancePolicies: [], noncompliantDevices: 3 },
    defender: { realTimeProtection: false, tamperProtection: false, asrRules: [{ id: 'block-office-child', mode: 'audit' }] },
    purview: { auditLogEnabled: false, dlpPolicies: [], retentionPolicies: [] },
    exchange: { externalForwardingAllowed: true, basicAuthEnabled: true, mailboxAuditEnabled: false, dkim: [{ domain: 'contoso.com', enabled: false }] },
    m365: { securityDefaultsEnabled: false, legacyAuthBlocked: false, unifiedAuditLog: false },
    teams: { externalAccessAllowed: true, allowFederatedUsers: true, anonymousJoin: true, guestAccess: true },
    sharepoint: { externalSharing: 'anyone', defaultLinkType: 'anonymous', legacyAuth: true },
    onedrive: { externalSharing: 'anyone', syncUnmanaged: true },
    mdo: { safeLinks: false, safeAttachments: false, antiPhishing: false },
    mcas: { enabled: true, oauthAppPolicies: 0, anomalyPolicies: 0 },
    powerplatform: { tenantIsolation: false, dlpPolicies: [], environments: [{ name: 'Default', dlp: false }] }
  }, null, 2);

  var DEMO_NMAP = [
    'Nmap scan report for dc01.lab.local (10.10.0.5)',
    '21/tcp   open  ftp     vsftpd 3.0 (Anonymous login allowed)',
    '23/tcp   open  telnet',
    '3389/tcp open  ms-wbt-server',
    '| ssl-enum-ciphers: TLSv1.0 supported'
  ].join('\n');

  var PANEL_HTML = [
    '<div id="p-audit" class="panel">',
    '  <div class="pt">DEFENSIVE AUDIT <span class="ptd">— AD · Entra ID · M365 · servicios · inventario (blue-team, offline-first)</span></div>',
    '  <div class="tabs">',
    '    <div class="tab on" onclick="stab(\'aud\',\'posture\',this)">POSTURE</div>',
    '    <div class="tab" onclick="stab(\'aud\',\'identity\',this)">IDENTITY</div>',
    '    <div class="tab" onclick="stab(\'aud\',\'m365\',this)">M365</div>',
    '    <div class="tab" onclick="stab(\'aud\',\'nmap\',this)">NMAP</div>',
    '    <div class="tab" onclick="stab(\'aud\',\'inv\',this)">INVENTORY</div>',
    '    <div class="tab" onclick="stab(\'aud\',\'diff\',this)">DIFF</div>',
    '    <div class="tab" onclick="stab(\'aud\',\'hist\',this)">HISTORY</div>',
    '    <div class="tab" onclick="stab(\'aud\',\'diag\',this)">DIAGNOSTICS</div>',
    '  </div>',

    '  <div id="aud-posture" class="tab-content on">',
    '    <div class="aud-hint">Salida cruda de NetExec/NXC → hallazgos de hardening (local, sin red).</div>',
    '    <div class="ig"><div class="lbl">NETEXEC RAW OUTPUT</div><textarea class="fi" id="aud-raw" rows="6"></textarea></div>',
    '    <div class="row" style="margin-top:6px"><button class="rbtn" id="aud-run">▶ ANALIZAR POSTURA</button><button class="kbtn" id="aud-demo">DEMO</button></div>',
    '    <div id="aud-val" class="val-msg"></div><div id="aud-out"></div></div>',

    '  <div id="aud-identity" class="tab-content">',
    '    <div class="aud-hint">Identidades <b>AD · Entra ID · Entra DS · híbrido</b>. Importa JSON (Graph o normalizado) o CSV para auditar <b>offline</b>.</div>',
    '    <div class="ig"><div class="lbl">JSON (Graph export o esquema normalizado)</div><textarea class="fi" id="idn-json" rows="6"></textarea></div>',
    '    <div class="row" style="margin-top:6px"><button class="rbtn" id="idn-run">▶ ANALIZAR JSON</button><button class="kbtn" id="idn-demo">DEMO</button></div>',
    '    <div class="row" style="margin-top:8px">',
    '      <div class="ig w3"><div class="lbl">CSV (import offline)</div><textarea class="fi" id="idn-csv" rows="3" placeholder="upn,isPrivileged,mfaRegistered,userType"></textarea></div>',
    '      <div class="ig"><div class="lbl">CSV KIND</div><select class="fi" id="idn-csv-kind"><option value="users">users</option><option value="adUsers">adUsers</option></select><button class="rbtn" id="idn-csv-run" style="margin-top:6px">▶ ANALIZAR CSV</button></div></div>',
    '    <details class="aud-live"><summary>Conexión viva (Microsoft Graph · solo lectura)</summary>',
    '      <div class="aud-hint" id="idn-scopes">Scopes…</div>',
    '      <div class="aud-hint" style="color:var(--yellow)">El token se usa solo para esta petición y <b>no se almacena</b>. Obtenlo con herramientas oficiales (az CLI / Graph Explorer).</div>',
    '      <div class="ig"><div class="lbl">ACCESS TOKEN (read-only)</div><input class="fi" id="idn-token" type="password" autocomplete="off"></div>',
    '      <div class="row" style="margin-top:6px"><button class="rbtn" id="idn-graph-run">▶ CONECTAR (SOLO LECTURA)</button></div></details>',
    '    <div id="idn-val" class="val-msg"></div><div id="idn-out"></div></div>',

    '  <div id="aud-m365" class="tab-content">',
    '    <div class="aud-hint">Auditoría de <b>Intune · Defender · Purview · Exchange Online · seguridad M365</b>. Importa JSON para auditar offline.</div>',
    '    <div class="ig"><div class="lbl">JSON (esquema M365 normalizado)</div><textarea class="fi" id="m365-json" rows="7"></textarea></div>',
    '    <div class="row" style="margin-top:6px"><button class="rbtn" id="m365-run">▶ ANALIZAR M365</button><button class="kbtn" id="m365-demo">DEMO</button></div>',
    '    <div id="m365-val" class="val-msg"></div><div id="m365-out"></div></div>',

    '  <div id="aud-nmap" class="tab-content">',
    '    <div class="aud-hint">Salida normal de Nmap (<code>-sV</code>) → servicios expuestos/riesgosos.</div>',
    '    <div class="ig"><div class="lbl">NMAP OUTPUT</div><textarea class="fi" id="nma-raw" rows="6"></textarea></div>',
    '    <div class="row" style="margin-top:6px"><button class="rbtn" id="nma-run">▶ AUDITAR SERVICIOS</button><button class="kbtn" id="nma-demo">DEMO</button></div>',
    '    <div id="nma-val" class="val-msg"></div><div id="nma-out"></div></div>',

    '  <div id="aud-inv" class="tab-content">',
    '    <div class="aud-hint">Ejecuciones NetExec separadas por <code>---</code> → inventario deduplicado.</div>',
    '    <div class="ig"><div class="lbl">RUNS (--- SEPARADO)</div><textarea class="fi" id="aud-inv-raw" rows="6"></textarea></div>',
    '    <div class="row" style="margin-top:6px"><button class="rbtn" id="aud-inv-run">▶ CONSTRUIR INVENTARIO</button></div>',
    '    <div id="aud-inv-val" class="val-msg"></div><div id="aud-inv-out"></div></div>',

    '  <div id="aud-diff" class="tab-content">',
    '    <div class="aud-hint">Compara dos barridos NetExec: hosts nuevos/eliminados, shares→escribibles, credenciales nuevas.</div>',
    '    <div class="row"><div class="ig w3"><div class="lbl">BARRIDO ANTERIOR</div><textarea class="fi" id="dff-old" rows="5"></textarea></div>',
    '      <div class="ig w3"><div class="lbl">BARRIDO NUEVO</div><textarea class="fi" id="dff-new" rows="5"></textarea></div></div>',
    '    <div class="row" style="margin-top:6px"><button class="rbtn" id="dff-run">▶ COMPARAR</button></div>',
    '    <div id="dff-val" class="val-msg"></div><div id="dff-out"></div></div>',

    '  <div id="aud-hist" class="tab-content">',
    '    <div class="aud-hint">Baselines (snapshots) y comparación histórica de auditorías. Guarda un snapshot desde la barra de export de cualquier análisis.</div>',
    '    <div class="lbl" style="margin-top:4px">CAPACIDADES POR LICENCIA / PERMISO</div><div id="hist-caps" class="aud-diag-grid"></div>',
    '    <div class="lbl" style="margin-top:10px">SNAPSHOTS</div><div id="hist-list" class="aud-hint">—</div>',
    '    <div class="row" style="margin-top:6px"><div class="ig"><div class="lbl">ANTERIOR</div><select class="fi" id="hist-old"></select></div>',
    '      <div class="ig"><div class="lbl">NUEVO</div><select class="fi" id="hist-new"></select></div>',
    '      <div class="ig"><div class="lbl">&nbsp;</div><button class="rbtn" id="hist-cmp">▶ COMPARAR</button></div></div>',
    '    <div id="hist-out"></div></div>',

    '  <div id="aud-diag" class="tab-content">',
    '    <div class="aud-hint">Auto-chequeo del entorno del servidor.</div>',
    '    <div class="row"><button class="rbtn" id="aud-diag-run">▶ EJECUTAR DIAGNÓSTICO</button></div>',
    '    <div id="aud-diag-out" class="aud-diag-grid"></div></div>',
    '</div>'
  ].join('\n');

  var SIDEBAR_HTML = [
    '<div class="acc-cat open" onclick="toggleAcc(this)" style="color:var(--cyan);border-bottom-color:#0a2030">DEFENSE <span class="acc-arrow">▶</span></div>',
    '<div class="acc-items open" id="acc-defense">',
    '  <div class="s-item" onclick="sw(\'audit\',this)"><div class="s-dot" style="background:var(--cyan)"></div><span class="s-icon" style="color:var(--cyan)">◆</span>AUDIT / IDENTITY <span class="s-badge" style="color:var(--cyan);border-color:#0a2030">BLUE</span></div>',
    '</div>'
  ].join('\n');

  // ── runners ──
  function runPosture() {
    var raw = $('aud-raw').value.trim(); if (!raw) return setMsg('aud-val', 'Pega salida de NetExec.', false);
    setMsg('aud-val', 'Analizando…');
    api('/api/audit/posture', { raw: raw }).then(function (r) {
      setMsg('aud-val', ''); record('posture', r, '/api/audit/report', { raw: raw });
      $('aud-out').innerHTML = renderReport(r) + exportBar('posture');
    }).catch(function (e) { setMsg('aud-val', 'Error: ' + e.message, false); });
  }

  function runIdentity(body, outMsg, src) {
    setMsg(outMsg, 'Analizando…');
    return api('/api/identity/audit', body).then(function (r) {
      setMsg(outMsg, ''); record('identity', r, '/api/identity/report', src || body);
      $('idn-out').innerHTML = renderReport(r, { byScope: true }) + exportBar('identity');
    }).catch(function (e) { setMsg(outMsg, 'Error: ' + e.message, false); });
  }
  function runIdentityGraph() {
    var token = $('idn-token').value.trim(); if (!token) return setMsg('idn-val', 'Pega un access token.', false);
    setMsg('idn-val', 'Conectando a Microsoft Graph (solo lectura)…');
    api('/api/identity/graph', { access_token: token }).then(function (r) {
      $('idn-token').value = ''; setMsg('idn-val', r.graph_errors && Object.keys(r.graph_errors).length ? ('Parcial — sin permiso en: ' + Object.keys(r.graph_errors).join(', ')) : '');
      record('identity', r, '/api/identity/report', { data: JSON.stringify(r) });
      $('idn-out').innerHTML = renderReport(r, { byScope: true }) + exportBar('identity');
    }).catch(function (e) { setMsg('idn-val', 'Error: ' + e.message, false); });
  }

  function runM365() {
    var txt = $('m365-json').value.trim(); if (!txt) return setMsg('m365-val', 'Pega JSON de M365.', false);
    setMsg('m365-val', 'Analizando…');
    api('/api/m365/audit', { data: txt }).then(function (r) {
      setMsg('m365-val', ''); record('m365', r, '/api/m365/report', { data: txt });
      $('m365-out').innerHTML = renderReport(r, { byScope: true }) + exportBar('m365');
    }).catch(function (e) { setMsg('m365-val', 'Error: ' + e.message, false); });
  }

  function runNmap() {
    var raw = $('nma-raw').value.trim(); if (!raw) return setMsg('nma-val', 'Pega salida de Nmap.', false);
    setMsg('nma-val', 'Analizando…');
    api('/api/nmap/audit', { raw: raw }).then(function (r) {
      setMsg('nma-val', ''); $('nma-out').innerHTML = renderReport(r);
    }).catch(function (e) { setMsg('nma-val', 'Error: ' + e.message, false); });
  }

  function splitRuns(t) { return (t || '').split(/^\s*---\s*$/m).map(function (s) { return s.trim(); }).filter(function (s) { return s.length; }); }

  function buildInventory() {
    var runs = splitRuns($('aud-inv-raw').value); if (!runs.length) return setMsg('aud-inv-val', 'Pega al menos una ejecución.', false);
    setMsg('aud-inv-val', 'Construyendo…');
    api('/api/audit/inventory', { raws: runs }).then(function (inv) { setMsg('aud-inv-val', ''); $('aud-inv-out').innerHTML = renderInventory(inv); }).catch(function (e) { setMsg('aud-inv-val', 'Error: ' + e.message, false); });
  }

  function table(h, rows) {
    return '<table class="aud-table"><thead><tr>' + h.map(function (x) { return '<th>' + esc(x) + '</th>'; }).join('') + '</tr></thead><tbody>' +
      rows.map(function (r) { return '<tr>' + r.map(function (c) { return '<td>' + esc(c) + '</td>'; }).join('') + '</tr>'; }).join('') + '</tbody></table>';
  }

  function renderInventory(inv) {
    var s = inv.summary || {};
    var out = '<div class="aud-chips">' + ['hosts', 'shares', 'credentials', 'admin_credentials', 'users', 'domains'].map(function (k) { return '<span class="aud-chip aud-sev-info">' + k + ': ' + (s[k] || 0) + '</span>'; }).join('') + '</div>';
    if ((inv.hosts || []).length) out += '<div class="lbl" style="margin-top:10px">HOSTS</div>' + table(['IP', 'Name', 'Domain', 'Signing', 'SMBv1', 'Protocols'], inv.hosts.map(function (h) { return [h.ip, h.name, h.domain, h.signing, h.smbv1, (h.protocols || []).join(',')]; }));
    if ((inv.credentials || []).length) out += '<div class="lbl" style="margin-top:10px">CREDENTIALS</div>' + table(['Identity', 'Secret', 'Admin', 'Hosts'], inv.credentials.map(function (c) { return [c.identity, c.secret, c.admin ? 'YES' : '', (c.hosts || []).join(', ')]; }));
    if ((inv.shares || []).length) out += '<div class="lbl" style="margin-top:10px">SHARES</div>' + table(['Target', 'Share', 'Permission', 'Comment'], inv.shares.map(function (sh) { return [sh.target, sh.share, sh.permission, sh.comment]; }));
    return out;
  }

  function runDiff() {
    var o = splitRuns($('dff-old').value), n = splitRuns($('dff-new').value);
    if (!o.length || !n.length) return setMsg('dff-val', 'Rellena ambos barridos.', false);
    setMsg('dff-val', 'Comparando…');
    api('/api/audit/diff', { old_raws: o, new_raws: n }).then(function (d) {
      setMsg('dff-val', ''); var s = d.summary || {};
      var out = '<div class="aud-chips">' + [['new_hosts', 'aud-sev-high'], ['removed_hosts', 'aud-sev-info'], ['shares_became_writable', 'aud-sev-critical'], ['new_credentials', 'aud-sev-high']].map(function (k) { return '<span class="aud-chip ' + k[1] + '">' + k[0] + ': ' + (s[k[0]] || 0) + '</span>'; }).join('') + '</div>';
      if ((d.new_hosts || []).length) out += '<div class="lbl" style="margin-top:8px">HOSTS NUEVOS</div><div class="aud-hint">' + d.new_hosts.map(esc).join(', ') + '</div>';
      if ((d.shares_became_writable || []).length) out += '<div class="lbl" style="margin-top:8px">SHARES → ESCRIBIBLES</div>' + table(['Target', 'Share', 'Permission'], d.shares_became_writable.map(function (x) { return [x.target, x.share, x.permission]; }));
      if ((d.new_credentials || []).length) out += '<div class="lbl" style="margin-top:8px">CREDENCIALES NUEVAS</div>' + table(['Identity', 'Secret', 'Admin'], d.new_credentials.map(function (c) { return [c.identity, c.secret, c.admin ? 'YES' : '']; }));
      $('dff-out').innerHTML = out;
    }).catch(function (e) { setMsg('dff-val', 'Error: ' + e.message, false); });
  }

  function runDiag() {
    $('aud-diag-out').innerHTML = '<div class="aud-hint">Ejecutando…</div>';
    api('/api/diagnostics').then(function (d) {
      var cells = [['Python', d.python, d.python_ok], ['Platform', d.platform, true], ['root', d.is_root ? 'yes' : 'no', true], ['venv', d.venv_present ? 'yes' : 'no', d.venv_present], ['data/ writable', d.data_dir_writable ? 'yes' : 'no', d.data_dir_writable], ['/tmp writable', d.tmp_writable ? 'yes' : 'no', d.tmp_writable], ['disk free GB', d.disk_free_gb == null ? '?' : d.disk_free_gb, d.disk_free_gb == null || d.disk_free_gb > 1], ['bind', d.bind, true]];
      $('aud-diag-out').innerHTML = cells.map(function (c) { return '<div class="aud-diag-cell"><div class="aud-diag-k">' + esc(c[0]) + '</div><div class="aud-diag-v ' + (c[2] ? 'aud-ok' : 'aud-bad') + '">' + esc(c[1]) + '</div></div>'; }).join('');
    }).catch(function (e) { $('aud-diag-out').innerHTML = '<div class="aud-bad">Error: ' + esc(e.message) + '</div>'; });
  }

  function loadScopes() {
    api('/api/identity/scopes').then(function (d) { $('idn-scopes').innerHTML = 'Scopes (solo lectura): <b>' + (d.scopes || []).map(esc).join(', ') + '</b>'; }).catch(function () {});
  }
  function loadCaps() {
    api('/api/defense/capabilities').then(function (d) {
      $('hist-caps').innerHTML = (d.capabilities || []).map(function (c) {
        return '<div class="aud-diag-cell"><div class="aud-diag-k">' + esc(c.title) + '</div>' +
          '<div class="aud-diag-v" style="font-size:11px">' + (c.offline ? '<span class="aud-ok">offline</span>' : '') +
          (c.live ? ' <span class="aud-ok">live</span>' : '') + '</div>' +
          '<div class="aud-diag-k" style="margin-top:3px">lic: ' + esc(c.license) + '</div>' +
          '<div class="aud-diag-k">scope: ' + esc(c.scope) + '</div></div>';
      }).join('');
    }).catch(function () {});
  }
  function loadSnapshots() {
    api('/api/audit/snapshots').then(function (d) {
      var snaps = d.snapshots || [];
      $('hist-list').innerHTML = snaps.length ? snaps.map(function (s) { return '• <b>' + esc(s.label || s.id) + '</b> <span style="color:var(--mut)">[' + esc(s.kind) + ' · score ' + esc(s.score) + ' · ' + esc((s.ts || '').slice(0, 19)) + ']</span>'; }).join('<br>') : '— sin snapshots —';
      var opts = '<option value="">—</option>' + snaps.map(function (s) { return '<option value="' + esc(s.id) + '">' + esc(s.label || s.id) + ' (' + esc(s.kind) + ')</option>'; }).join('');
      $('hist-old').innerHTML = opts; $('hist-new').innerHTML = opts;
    }).catch(function () {});
  }
  function compareSnapshots() {
    var o = $('hist-old').value, n = $('hist-new').value;
    if (!o || !n) return;
    api('/api/audit/diff-reports', { old: o, new: n }).then(function (d) {
      var delta = d.score_delta == null ? '?' : (d.score_delta > 0 ? '+' : '') + d.score_delta;
      var out = '<div class="aud-chips" style="margin-top:8px"><span class="aud-chip aud-sev-info">score ' + esc(d.score_old) + ' → ' + esc(d.score_new) + ' (' + esc(delta) + ')</span>' +
        '<span class="aud-chip aud-sev-high">nuevos: ' + d.summary.new + '</span><span class="aud-chip aud-sev-low">resueltos: ' + d.summary.resolved + '</span><span class="aud-chip aud-sev-info">persistentes: ' + d.summary.persistent + '</span></div>';
      if (d.new_findings.length) out += '<div class="lbl" style="margin-top:8px">NUEVOS</div>' + table(['Sev', 'Scope', 'Title'], d.new_findings.map(function (f) { return [f.severity, f.scope, f.title]; }));
      if (d.resolved_findings.length) out += '<div class="lbl" style="margin-top:8px">RESUELTOS</div>' + table(['Sev', 'Scope', 'Title'], d.resolved_findings.map(function (f) { return [f.severity, f.scope, f.title]; }));
      $('hist-out').innerHTML = out;
    }).catch(function (e) { $('hist-out').innerHTML = '<div class="aud-bad">' + esc(e.message) + '</div>'; });
  }

  function mount() {
    if (!window.X9 || typeof sw !== 'function' || typeof stab !== 'function') return setTimeout(mount, 100);
    var sidebar = $('sidebar'), content = $('content');
    if (!sidebar || !content || $('p-audit')) return;
    sidebar.insertAdjacentHTML('beforeend', SIDEBAR_HTML);
    content.insertAdjacentHTML('beforeend', PANEL_HTML);

    $('aud-run').addEventListener('click', runPosture);
    $('aud-demo').addEventListener('click', function () { $('aud-raw').value = DEMO_NXC; });
    $('idn-run').addEventListener('click', function () { var t = $('idn-json').value.trim(); if (!t) return setMsg('idn-val', 'Pega JSON.', false); runIdentity({ data: t }, 'idn-val'); });
    $('idn-csv-run').addEventListener('click', function () { var t = $('idn-csv').value.trim(); if (!t) return setMsg('idn-val', 'Pega CSV.', false); runIdentity({ csv: t, kind: $('idn-csv-kind').value }, 'idn-val'); });
    $('idn-graph-run').addEventListener('click', runIdentityGraph);
    $('idn-demo').addEventListener('click', function () { $('idn-json').value = DEMO_IDENTITY; });
    $('m365-run').addEventListener('click', runM365);
    $('m365-demo').addEventListener('click', function () { $('m365-json').value = DEMO_M365; });
    $('nma-run').addEventListener('click', runNmap);
    $('nma-demo').addEventListener('click', function () { $('nma-raw').value = DEMO_NMAP; });
    $('aud-inv-run').addEventListener('click', buildInventory);
    $('dff-run').addEventListener('click', runDiff);
    $('aud-diag-run').addEventListener('click', runDiag);
    $('hist-cmp').addEventListener('click', compareSnapshots);

    // Export bars (event delegation — the bars are rendered dynamically).
    content.addEventListener('click', function (ev) {
      var btn = ev.target.closest ? ev.target.closest('[data-exp]') : null;
      if (!btn) return;
      var bar = btn.closest('.aud-exp'); if (!bar) return;
      doExport(bar.getAttribute('data-area'), btn.getAttribute('data-exp'));
    });

    loadScopes(); loadCaps(); loadSnapshots();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mount);
  else mount();
})();

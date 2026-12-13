/* 404x9-evil-kit — shared front-end core.
 *
 * First step of the progressive extraction of behaviour out of the
 * index.html monolith: a single fetch wrapper and an HTML-escape helper that
 * new modules reuse instead of re-implementing them. Existing inline code is
 * intentionally left untouched — this only *adds* a namespace (window.X9).
 */
(function () {
  'use strict';

  async function api(path, body, opts) {
    const hasBody = body !== undefined && body !== null;
    const init = Object.assign({
      method: hasBody ? 'POST' : 'GET',
      headers: hasBody ? { 'Content-Type': 'application/json' } : {},
      body: hasBody ? JSON.stringify(body) : undefined,
    }, opts || {});

    const r = await fetch(path, init);
    const ct = r.headers.get('content-type') || '';
    const data = ct.indexOf('application/json') !== -1 ? await r.json() : await r.text();
    if (!r.ok) {
      const msg = (data && data.error) ? data.error : ('HTTP ' + r.status);
      const err = new Error(msg);
      err.status = r.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function esc(s) {
    return String(s === null || s === undefined ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  window.X9 = window.X9 || {};
  window.X9.api = api;
  window.X9.esc = esc;
})();

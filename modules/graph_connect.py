"""
graph_connect.py — Authorized, READ-ONLY Microsoft Graph collector.

This is the optional "live" path that feeds modules.identity_audit. It is built
around three hard rules:

1. **Read-only, least privilege.** Only the delegated/application permissions in
   :data:`READ_ONLY_SCOPES` are needed — every one is a ``*.Read`` / ``*.Read.All``
   scope. The collector never writes to the directory.
2. **No credential storage.** This module never persists tokens, secrets or
   client ids. The caller supplies an *already-acquired* access token (obtained
   out-of-band through official Microsoft tooling — e.g.
   ``az account get-access-token --resource https://graph.microsoft.com`` or
   Microsoft Graph Explorer / a device-code flow). The token lives only in
   memory for the duration of the request and is discarded afterwards.
3. **No new dependencies.** Uses urllib from the standard library.

The returned bundle is shaped for :func:`modules.identity_audit.normalize_graph`.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request

GRAPH_BASE = 'https://graph.microsoft.com/v1.0'
GRAPH_BETA = 'https://graph.microsoft.com/beta'

# Least-privilege, READ-ONLY scopes required to run the identity audit.
READ_ONLY_SCOPES = [
    'Directory.Read.All',
    'Policy.Read.All',
    'Application.Read.All',
    'RoleManagement.Read.Directory',
    'AuditLog.Read.All',
    'Device.Read.All',
    'UserAuthenticationMethod.Read.All',
    'SecurityEvents.Read.All',
]

# bundle-key → (base, odata path). Keys match normalize_graph's expectations.
GRAPH_ENDPOINTS = {
    'users': (GRAPH_BASE,
              "/users?$select=userPrincipalName,displayName,accountEnabled,"
              "userType,signInActivity,onPremisesSyncEnabled,passwordPolicies"
              "&$top=999"),
    'directoryRoles': (GRAPH_BASE, "/directoryRoles?$expand=members"),
    'conditionalAccess': (GRAPH_BASE, "/identity/conditionalAccess/policies"),
    'applications': (GRAPH_BASE, "/applications?$top=999"),
    'servicePrincipals': (GRAPH_BASE, "/servicePrincipals?$top=999"),
    'devices': (GRAPH_BASE,
                "/devices?$select=displayName,operatingSystem,isCompliant,"
                "isManaged,approximateLastSignInDateTime&$top=999"),
    'secureScores': (GRAPH_BASE, "/security/secureScores?$top=1"),
}


def _get(url: str, token: str, timeout: int) -> dict:
    req = urllib.request.Request(url, headers={
        'Authorization': 'Bearer ' + token,
        'Accept': 'application/json',
        'ConsistencyLevel': 'eventual',
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode('utf-8', 'replace') or '{}')


def _collect(url: str, token: str, timeout: int, max_pages: int = 20) -> list:
    """Follow @odata.nextLink paging, read-only, with a hard page cap."""
    out: list = []
    pages = 0
    while url and pages < max_pages:
        data = _get(url, token, timeout)
        out.extend(data.get('value', []) if isinstance(data, dict) else [])
        url = data.get('@odata.nextLink') if isinstance(data, dict) else None
        pages += 1
    return out


def fetch_bundle(access_token: str, timeout: int = 30,
                 include: list | None = None) -> dict:
    """Pull the read-only Graph collections needed for the identity audit.

    ``access_token`` is used only for these GET calls and is never stored.
    Returns a bundle dict ready for ``normalize_graph``. Each collection is
    fetched independently so a single permission gap degrades gracefully
    (that endpoint is recorded under ``_errors`` instead of aborting).
    """
    if not access_token or not isinstance(access_token, str):
        raise ValueError('Se requiere un access token de Microsoft Graph.')

    include = set(include) if include else set(GRAPH_ENDPOINTS)
    bundle: dict = {'source': 'entra', '_errors': {}}
    for key, (base, path) in GRAPH_ENDPOINTS.items():
        if key not in include:
            continue
        try:
            bundle[key] = {'value': _collect(base + path, access_token, timeout)}
        except urllib.error.HTTPError as e:
            bundle['_errors'][key] = f'HTTP {e.code}'
        except Exception as e:  # network/parse — degrade gracefully
            bundle['_errors'][key] = str(e)
    return bundle

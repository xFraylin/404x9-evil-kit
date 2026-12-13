"""
audit_capabilities.py — Capability / license matrix for the DEFENSE module.

Pure data (plus one helper) describing, for each audit area, what it needs to
run: whether it works fully offline from an import, which read-only Microsoft
Graph scope the *live* collector needs, and which tenant license/plan typically
gates the underlying data. The UI renders this so an operator can tell, up
front, which checks their tenant and permissions actually support.
"""

from __future__ import annotations

# area → metadata
CAPABILITIES = {
    'ad-identity': {
        'title': 'Active Directory / Entra DS identity',
        'offline': True, 'live': False,
        'scope': 'LDAP/LDAPS export (ldeep, bloodhound-python, windapsearch)',
        'license': 'None (on-prem AD / Entra Domain Services)',
    },
    'entra-identity': {
        'title': 'Entra ID — users, roles, MFA, apps',
        'offline': True, 'live': True,
        'scope': 'Directory.Read.All, Application.Read.All, '
                 'UserAuthenticationMethod.Read.All',
        'license': 'Microsoft Entra ID Free / P1',
    },
    'entra-ca': {
        'title': 'Conditional Access & CAE',
        'offline': True, 'live': True,
        'scope': 'Policy.Read.All',
        'license': 'Microsoft Entra ID P1',
    },
    'entra-pim': {
        'title': 'Privileged Identity Management',
        'offline': True, 'live': True,
        'scope': 'RoleManagement.Read.Directory',
        'license': 'Microsoft Entra ID P2',
    },
    'entra-id-protection': {
        'title': 'Identity Protection (risky users / sign-ins)',
        'offline': True, 'live': True,
        'scope': 'IdentityRiskyUser.Read.All, IdentityRiskEvent.Read.All',
        'license': 'Microsoft Entra ID P2',
    },
    'entra-signins': {
        'title': 'Sign-in logs (legacy auth)',
        'offline': True, 'live': True,
        'scope': 'AuditLog.Read.All',
        'license': 'Microsoft Entra ID P1',
    },
    'intune': {
        'title': 'Microsoft Intune device compliance',
        'offline': True, 'live': True,
        'scope': 'DeviceManagementConfiguration.Read.All',
        'license': 'Microsoft Intune',
    },
    'defender': {
        'title': 'Microsoft Defender for Endpoint',
        'offline': True, 'live': True,
        'scope': 'SecurityConfiguration.Read.All / Defender API',
        'license': 'Microsoft Defender for Endpoint P1/P2',
    },
    'purview': {
        'title': 'Microsoft Purview (audit / DLP / retention)',
        'offline': True, 'live': True,
        'scope': 'InformationProtectionPolicy.Read, AuditLog.Read.All',
        'license': 'Microsoft Purview (M365 E3/E5)',
    },
    'exchange': {
        'title': 'Exchange Online configuration',
        'offline': True, 'live': True,
        'scope': 'Exchange.ManageAsApp (read-only) / Graph reports',
        'license': 'Exchange Online',
    },
    'm365-security': {
        'title': 'Microsoft 365 tenant security settings',
        'offline': True, 'live': True,
        'scope': 'Policy.Read.All, SecurityEvents.Read.All',
        'license': 'Microsoft 365 (all plans)',
    },
    'entra-consent-grants': {
        'title': 'OAuth consent grants (illicit consent)',
        'offline': True, 'live': True,
        'scope': 'DelegatedPermissionGrant.Read.All, Directory.Read.All',
        'license': 'Microsoft Entra ID Free / P1',
    },
    'teams': {
        'title': 'Microsoft Teams external/guest access',
        'offline': True, 'live': True,
        'scope': 'TeamworkAppSettings.Read.All / Teams admin reports',
        'license': 'Microsoft Teams (M365)',
    },
    'sharepoint': {
        'title': 'SharePoint Online external sharing',
        'offline': True, 'live': True,
        'scope': 'Sites.Read.All / SharePoint tenant settings (read-only)',
        'license': 'SharePoint Online',
    },
    'onedrive': {
        'title': 'OneDrive for Business sharing & sync',
        'offline': True, 'live': True,
        'scope': 'Sites.Read.All / OneDrive admin settings (read-only)',
        'license': 'OneDrive for Business',
    },
    'mdo': {
        'title': 'Defender for Office 365 (Safe Links/Attachments/anti-phish)',
        'offline': True, 'live': True,
        'scope': 'ThreatAssessment.Read.All / Defender for Office policies',
        'license': 'Microsoft Defender for Office 365 P1/P2',
    },
    'mcas': {
        'title': 'Defender for Cloud Apps (OAuth app governance)',
        'offline': True, 'live': False,
        'scope': 'Defender for Cloud Apps API (read-only)',
        'license': 'Microsoft Defender for Cloud Apps',
    },
    'power-platform': {
        'title': 'Power Platform DLP & tenant isolation',
        'offline': True, 'live': False,
        'scope': 'Power Platform admin API (read-only)',
        'license': 'Power Platform (per-environment)',
    },
}


def capability_matrix() -> list:
    """Return the capability matrix as a sorted list for the UI."""
    return [{'area': k, **v} for k, v in sorted(CAPABILITIES.items())]

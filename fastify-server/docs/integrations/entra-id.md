# Microsoft Entra ID Integration Guide

## Supported Protocols

- **OpenID Connect (OIDC):** Authorization Code + PKCE (`S256`), v2.0 discovery, JWKS signature verification, external MFA (`amr`/`acr`) extraction, RP-initiated & back-channel logout.
- **SAML 2.0:** SP-initiated SSO, signed assertion validation, X.509 certificate rotation, SLO.

## Required Redirect / ACS / Entity ID URLs

Replace `<PUBLIC_BASE_URL>` (e.g., `https://auth.example.com`) and `<PROVIDER_ID>` with the created provider UUID:

- **OIDC Redirect URI:** `<PUBLIC_BASE_URL>/api/v1/sso/oidc/<PROVIDER_ID>/callback`
- **OIDC Back-Channel Logout URL:** `<PUBLIC_BASE_URL>/api/v1/sso/oidc/<PROVIDER_ID>/backchannel-logout`
- **OIDC Front-Channel / Post-Logout URI:** `<PUBLIC_BASE_URL>/api/v1/sso/oidc/<PROVIDER_ID>/logout`
- **SAML SP Entity ID:** `<PUBLIC_BASE_URL>/api/v1/sso/saml/<PROVIDER_ID>/metadata`
- **SAML ACS URL (Reply URL):** `<PUBLIC_BASE_URL>/api/v1/sso/saml/<PROVIDER_ID>/acs`
- **SAML SLO URL:** `<PUBLIC_BASE_URL>/api/v1/sso/saml/<PROVIDER_ID>/slo`

## Configuration Example (OIDC)

```json
{
  "name": "Corporate Entra ID",
  "providerType": "ENTRA_ID",
  "protocol": "OIDC",
  "enabled": true,
  "isDefault": true,
  "domainIds": ["<VERIFIED_DOMAIN_UUID>"],
  "config": {
    "entraTenantId": "<AZURE_AD_TENANT_UUID>",
    "clientId": "<ENTRA_APP_CLIENT_ID>",
    "redirectUris": ["https://auth.example.com/api/v1/sso/oidc/<PROVIDER_ID>/callback"],
    "scopes": ["openid", "profile", "email"],
    "requireMfaFromProvider": false
  },
  "secrets": {
    "clientSecret": "<ENTRA_APP_CLIENT_SECRET>"
  }
}
```

## Required Azure Portal / Entra Configuration

1. App Registration -> Authentication -> Web Redirect URI = OIDC Redirect URI above.
2. Token configuration -> Optional claims -> include `email`, `upn`, `amr`, and `groups` (if needed).
3. Client Secret stored strictly in OpenBao at `eip/tenants/<tenantId>/providers/<providerId>`.

# Okta Integration Guide

## Supported Protocols

- **OpenID Connect (OIDC):** Authorization Code + PKCE (`S256`), Okta Authorization Server discovery (`default` or custom), `groups` and `amr` extraction, RP-initiated logout.
- **SAML 2.0:** SP-initiated and optional IdP-initiated SSO, signed assertion validation, X.509 certificate rotation, SLO.

## Required URLs

- **OIDC Redirect URI:** `<PUBLIC_BASE_URL>/api/v1/sso/oidc/<PROVIDER_ID>/callback`
- **SAML SP Entity ID (Audience URI):** `<PUBLIC_BASE_URL>/api/v1/sso/saml/<PROVIDER_ID>/metadata`
- **SAML ACS URL (Single Sign-On URL):** `<PUBLIC_BASE_URL>/api/v1/sso/saml/<PROVIDER_ID>/acs`
- **SAML SLO URL:** `<PUBLIC_BASE_URL>/api/v1/sso/saml/<PROVIDER_ID>/slo`

## Configuration Example (OIDC)

```json
{
  "name": "Okta Workforce",
  "providerType": "OKTA",
  "protocol": "OIDC",
  "enabled": true,
  "isDefault": true,
  "domainIds": ["<VERIFIED_DOMAIN_UUID>"],
  "config": {
    "oktaDomain": "acme.okta.com",
    "oktaAuthServerId": "default",
    "clientId": "<OKTA_CLIENT_ID>",
    "redirectUris": ["https://auth.example.com/api/v1/sso/oidc/<PROVIDER_ID>/callback"],
    "scopes": ["openid", "profile", "email", "groups"],
    "requireMfaFromProvider": false
  },
  "secrets": {
    "clientSecret": "<OKTA_CLIENT_SECRET>"
  }
}
```

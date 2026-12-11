# Active Directory Federation Services (ADFS) Integration Guide

## Supported Protocol

- **SAML 2.0:** SP-initiated SSO, optional IdP-initiated SSO (`allowIdpInitiated: true`), signed assertions, ADFS claim URIs (`emailaddress`, `upn`, `Group`, `authnmethodsreferences` for `multipleauthn` MFA detection), X.509 certificate rotation, and SAML Single Logout.

## Required Relying Party Trust Settings

- **Relying Party Identifier (SP Entity ID):** `<PUBLIC_BASE_URL>/api/v1/sso/saml/<PROVIDER_ID>/metadata`
- **SAML Assertion Consumer Endpoint (POST):** `<PUBLIC_BASE_URL>/api/v1/sso/saml/<PROVIDER_ID>/acs`
- **SAML Logout Endpoint (Redirect/POST):** `<PUBLIC_BASE_URL>/api/v1/sso/saml/<PROVIDER_ID>/slo`
- **SP Metadata URL (for ADFS import):** `<PUBLIC_BASE_URL>/api/v1/sso/saml/<PROVIDER_ID>/metadata`

## Configuration Example (SAML 2.0)

```json
{
  "name": "Corporate ADFS",
  "providerType": "ADFS",
  "protocol": "SAML",
  "enabled": true,
  "isDefault": false,
  "domainIds": ["<VERIFIED_DOMAIN_UUID>"],
  "config": {
    "idpEntityId": "http://adfs.corp.example.com/adfs/services/trust",
    "idpSsoUrl": "https://adfs.corp.example.com/adfs/ls/",
    "idpSloUrl": "https://adfs.corp.example.com/adfs/ls/?wa=wsignout1.0",
    "idpMetadataUrl": "https://adfs.corp.example.com/FederationMetadata/2007-06/FederationMetadata.xml",
    "idpCertificates": ["<BASE64_OR_PEM_TOKEN_SIGNING_CERT>"],
    "spEntityId": "https://auth.example.com/api/v1/sso/saml/<PROVIDER_ID>/metadata",
    "acsUrl": "https://auth.example.com/api/v1/sso/saml/<PROVIDER_ID>/acs",
    "sloUrl": "https://auth.example.com/api/v1/sso/saml/<PROVIDER_ID>/slo",
    "wantAssertionsSigned": true,
    "wantAuthnResponseSigned": true,
    "allowIdpInitiated": false,
    "signatureAlgorithm": "sha256",
    "requireMfaFromProvider": false
  }
}
```

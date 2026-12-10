-- Migration 0003: Create Phase 2 identity, federation, session, refresh token, and audit tables

-- Support composite foreign keys referencing tenant_domains(tenant_id, id)
ALTER TABLE tenant_domains
  ADD CONSTRAINT uq_tenant_domains_tenant_id_id UNIQUE (tenant_id, id);

CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  email VARCHAR(320) NOT NULL,
  email_verified BOOLEAN NOT NULL DEFAULT FALSE,
  display_name VARCHAR(200),
  given_name VARCHAR(100),
  family_name VARCHAR(100),
  status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
  password_hash TEXT,
  password_updated_at TIMESTAMPTZ,
  last_login_at TIMESTAMPTZ,
  profile JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at TIMESTAMPTZ,
  CONSTRAINT uq_users_tenant_email UNIQUE (tenant_id, email),
  CONSTRAINT uq_users_tenant_id_id UNIQUE (tenant_id, id),
  CONSTRAINT chk_users_status CHECK (status IN ('ACTIVE', 'DISABLED', 'PENDING', 'DELETED'))
);

CREATE INDEX IF NOT EXISTS idx_users_tenant_status ON users (tenant_id, status);

CREATE TABLE IF NOT EXISTS identity_providers (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name VARCHAR(200) NOT NULL,
  provider_type VARCHAR(32) NOT NULL,
  protocol VARCHAR(16) NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  is_default BOOLEAN NOT NULL DEFAULT FALSE,
  issuer VARCHAR(512),
  config JSONB NOT NULL DEFAULT '{}'::jsonb,
  secret_ref VARCHAR(512),
  last_validated_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT uq_identity_providers_tenant_id_id UNIQUE (tenant_id, id),
  CONSTRAINT uq_identity_providers_tenant_name UNIQUE (tenant_id, name),
  CONSTRAINT chk_idp_type CHECK (provider_type IN ('ENTRA_ID', 'OKTA', 'ADFS', 'GENERIC_OIDC', 'GENERIC_SAML')),
  CONSTRAINT chk_idp_protocol CHECK (protocol IN ('OIDC', 'SAML'))
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_identity_providers_default_per_tenant
  ON identity_providers (tenant_id)
  WHERE is_default = TRUE;

CREATE TABLE IF NOT EXISTS identity_provider_domains (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL,
  provider_id UUID NOT NULL,
  domain_id UUID NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT uq_idp_domains_tenant_domain UNIQUE (tenant_id, domain_id),
  CONSTRAINT fk_idp_domains_provider FOREIGN KEY (tenant_id, provider_id) REFERENCES identity_providers(tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT fk_idp_domains_domain FOREIGN KEY (tenant_id, domain_id) REFERENCES tenant_domains(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS external_identities (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id UUID NOT NULL,
  provider_id UUID NOT NULL,
  provider_subject VARCHAR(512) NOT NULL,
  email VARCHAR(320),
  attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
  last_authenticated_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT uq_external_identities_subject UNIQUE (tenant_id, provider_id, provider_subject),
  CONSTRAINT fk_external_identities_user FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT fk_external_identities_provider FOREIGN KEY (tenant_id, provider_id) REFERENCES identity_providers(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_external_identities_user ON external_identities (tenant_id, user_id);

CREATE TABLE IF NOT EXISTS user_sessions (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL,
  user_id UUID NOT NULL,
  auth_method VARCHAR(32) NOT NULL,
  provider_id UUID,
  external_subject VARCHAR(512),
  mfa_verified BOOLEAN NOT NULL DEFAULT FALSE,
  ip_address VARCHAR(64),
  user_agent VARCHAR(512),
  expires_at TIMESTAMPTZ NOT NULL,
  idle_expires_at TIMESTAMPTZ NOT NULL,
  last_activity_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  revoked_at TIMESTAMPTZ,
  revoked_reason VARCHAR(200),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT uq_user_sessions_tenant_id_id UNIQUE (tenant_id, id),
  CONSTRAINT fk_user_sessions_user FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT chk_user_sessions_auth_method CHECK (auth_method IN ('LOCAL', 'OIDC', 'SAML'))
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions (tenant_id, user_id);
CREATE INDEX IF NOT EXISTS idx_user_sessions_active ON user_sessions (tenant_id, revoked_at, expires_at);

CREATE TABLE IF NOT EXISTS refresh_tokens (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL,
  session_id UUID NOT NULL,
  user_id UUID NOT NULL,
  token_family_id UUID NOT NULL,
  token_hash VARCHAR(128) NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  replaced_by_token_id UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT fk_refresh_tokens_session FOREIGN KEY (tenant_id, session_id) REFERENCES user_sessions(tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT fk_refresh_tokens_user FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family ON refresh_tokens (tenant_id, token_family_id);

CREATE TABLE IF NOT EXISTS auth_audit_events (
  id UUID PRIMARY KEY,
  tenant_id UUID REFERENCES tenants(id) ON DELETE CASCADE,
  actor_user_id UUID,
  event_type VARCHAR(64) NOT NULL,
  outcome VARCHAR(16) NOT NULL,
  correlation_id VARCHAR(128),
  ip_address VARCHAR(64),
  user_agent VARCHAR(512),
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT chk_auth_audit_outcome CHECK (outcome IN ('SUCCESS', 'FAILURE'))
);

CREATE INDEX IF NOT EXISTS idx_auth_audit_events_tenant_time ON auth_audit_events (tenant_id, occurred_at DESC);

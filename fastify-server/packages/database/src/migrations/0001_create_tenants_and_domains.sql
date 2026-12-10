-- Migration 0001: Create multi-tenant core tables (tenants, tenant_settings, tenant_domains)

CREATE TABLE IF NOT EXISTS tenants (
  id UUID PRIMARY KEY,
  name VARCHAR(200) NOT NULL,
  slug VARCHAR(100) NOT NULL UNIQUE,
  organization_name VARCHAR(200) NOT NULL,
  status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
  isolation_tier VARCHAR(32) NOT NULL DEFAULT 'SHARED_RLS',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at TIMESTAMPTZ,
  CONSTRAINT chk_tenants_status CHECK (status IN ('PROVISIONING', 'ACTIVE', 'SUSPENDED', 'DELETED')),
  CONSTRAINT chk_tenants_isolation_tier CHECK (isolation_tier IN ('SHARED_RLS', 'DEDICATED_SCHEMA'))
);

CREATE INDEX IF NOT EXISTS idx_tenants_status ON tenants (status);

CREATE TABLE IF NOT EXISTS tenant_settings (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL UNIQUE REFERENCES tenants(id) ON DELETE CASCADE,
  allow_local_auth BOOLEAN NOT NULL DEFAULT TRUE,
  enforce_sso BOOLEAN NOT NULL DEFAULT FALSE,
  require_mfa BOOLEAN NOT NULL DEFAULT FALSE,
  allowed_auth_methods JSONB NOT NULL DEFAULT '["LOCAL","OIDC","SAML"]'::jsonb,
  session_ttl_seconds INTEGER NOT NULL DEFAULT 28800,
  idle_timeout_seconds INTEGER NOT NULL DEFAULT 1800,
  jit_provisioning_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT chk_tenant_settings_session_ttl CHECK (session_ttl_seconds >= 300 AND session_ttl_seconds <= 2592000),
  CONSTRAINT chk_tenant_settings_idle_timeout CHECK (idle_timeout_seconds >= 60 AND idle_timeout_seconds <= session_ttl_seconds)
);

CREATE TABLE IF NOT EXISTS tenant_domains (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  domain_name VARCHAR(253) NOT NULL,
  is_primary BOOLEAN NOT NULL DEFAULT FALSE,
  status VARCHAR(32) NOT NULL DEFAULT 'PENDING',
  verification_method VARCHAR(32) NOT NULL DEFAULT 'DNS_TXT',
  verification_record_name VARCHAR(300) NOT NULL,
  verification_token VARCHAR(128) NOT NULL,
  verification_attempts INTEGER NOT NULL DEFAULT 0,
  last_checked_at TIMESTAMPTZ,
  verified_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ NOT NULL,
  next_revalidation_at TIMESTAMPTZ,
  failure_reason TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT uq_tenant_domains_tenant_domain UNIQUE (tenant_id, domain_name),
  CONSTRAINT chk_tenant_domains_status CHECK (status IN ('PENDING', 'VERIFIED', 'FAILED', 'REVOKED', 'EXPIRED')),
  CONSTRAINT chk_tenant_domains_method CHECK (verification_method IN ('DNS_TXT'))
);

-- Globally enforce that only one tenant may hold a VERIFIED domain at any point in time
CREATE UNIQUE INDEX IF NOT EXISTS uq_tenant_domains_verified_domain
  ON tenant_domains (domain_name)
  WHERE status = 'VERIFIED';

-- Enforce at most one primary domain per tenant
CREATE UNIQUE INDEX IF NOT EXISTS uq_tenant_domains_primary_per_tenant
  ON tenant_domains (tenant_id)
  WHERE is_primary = TRUE;

CREATE INDEX IF NOT EXISTS idx_tenant_domains_tenant_id ON tenant_domains (tenant_id);
CREATE INDEX IF NOT EXISTS idx_tenant_domains_domain_status ON tenant_domains (domain_name, status);

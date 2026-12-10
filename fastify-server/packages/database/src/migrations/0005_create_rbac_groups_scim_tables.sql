-- Migration 0005: Create Phase 3 RBAC, Group/Attribute Mapping, SCIM 2.0, and Provisioning tables

-- Extend users for SCIM Enterprise extension & provisioning precedence
ALTER TABLE users
  ADD COLUMN IF NOT EXISTS external_id VARCHAR(256),
  ADD COLUMN IF NOT EXISTS provisioned_source VARCHAR(32) NOT NULL DEFAULT 'MANUAL',
  ADD COLUMN IF NOT EXISTS scim_deactivated_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS department VARCHAR(200),
  ADD COLUMN IF NOT EXISTS job_title VARCHAR(200),
  ADD COLUMN IF NOT EXISTS employee_id VARCHAR(128),
  ADD COLUMN IF NOT EXISTS organization VARCHAR(200);

ALTER TABLE users
  DROP CONSTRAINT IF EXISTS chk_users_provisioned_source;
ALTER TABLE users
  ADD CONSTRAINT chk_users_provisioned_source CHECK (provisioned_source IN ('MANUAL', 'JIT', 'SCIM'));

CREATE UNIQUE INDEX IF NOT EXISTS uq_users_tenant_external_id
  ON users (tenant_id, external_id)
  WHERE external_id IS NOT NULL;

-- Permissions catalog
CREATE TABLE IF NOT EXISTS permissions (
  id UUID PRIMARY KEY,
  key VARCHAR(128) NOT NULL UNIQUE,
  description TEXT NOT NULL,
  scope VARCHAR(16) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT chk_permissions_scope CHECK (scope IN ('PLATFORM', 'TENANT'))
);

-- Roles (platform system roles have tenant_id IS NULL; tenant roles have tenant_id NOT NULL)
CREATE TABLE IF NOT EXISTS roles (
  id UUID PRIMARY KEY,
  tenant_id UUID REFERENCES tenants(id) ON DELETE CASCADE,
  slug VARCHAR(100) NOT NULL,
  name VARCHAR(200) NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  scope VARCHAR(16) NOT NULL,
  is_system BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT uq_roles_tenant_slug UNIQUE (tenant_id, slug),
  CONSTRAINT chk_roles_scope CHECK (scope IN ('PLATFORM', 'TENANT'))
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_roles_system_slug
  ON roles (slug)
  WHERE tenant_id IS NULL;

CREATE TABLE IF NOT EXISTS role_permissions (
  id UUID PRIMARY KEY,
  role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission_id UUID NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT uq_role_permissions_pair UNIQUE (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS user_roles (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id UUID NOT NULL,
  role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  assignment_source VARCHAR(32) NOT NULL DEFAULT 'MANUAL',
  source_mapping_id UUID,
  assigned_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT uq_user_roles_assignment UNIQUE (tenant_id, user_id, role_id, assignment_source),
  CONSTRAINT fk_user_roles_user FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT chk_user_roles_source CHECK (assignment_source IN ('MANUAL', 'JIT_GROUP_MAPPING', 'SCIM_GROUP_MAPPING', 'JIT_DEFAULT'))
);

CREATE INDEX IF NOT EXISTS idx_user_roles_user ON user_roles (tenant_id, user_id);

-- Groups & Memberships (SCIM 2.0 & External Groups)
CREATE TABLE IF NOT EXISTS groups (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  external_id VARCHAR(256),
  display_name VARCHAR(200) NOT NULL,
  description TEXT,
  source VARCHAR(32) NOT NULL DEFAULT 'MANUAL',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT uq_groups_tenant_name UNIQUE (tenant_id, display_name),
  CONSTRAINT uq_groups_tenant_id_id UNIQUE (tenant_id, id),
  CONSTRAINT chk_groups_source CHECK (source IN ('MANUAL', 'SCIM', 'EXTERNAL_IDP'))
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_groups_tenant_external_id
  ON groups (tenant_id, external_id)
  WHERE external_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS group_memberships (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL,
  group_id UUID NOT NULL,
  user_id UUID NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT uq_group_memberships_pair UNIQUE (tenant_id, group_id, user_id),
  CONSTRAINT fk_group_memberships_group FOREIGN KEY (tenant_id, group_id) REFERENCES groups(tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT fk_group_memberships_user FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

-- External Group-to-Role Mappings
CREATE TABLE IF NOT EXISTS group_role_mappings (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  provider_id UUID,
  external_group_identifier VARCHAR(512) NOT NULL,
  group_id UUID,
  role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  priority INTEGER NOT NULL DEFAULT 100,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_group_role_mappings_tenant ON group_role_mappings (tenant_id, enabled);

-- Identity Attribute Mappings
CREATE TABLE IF NOT EXISTS attribute_mappings (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  provider_id UUID NOT NULL,
  source_attribute VARCHAR(256) NOT NULL,
  target_field VARCHAR(64) NOT NULL,
  required BOOLEAN NOT NULL DEFAULT FALSE,
  default_value TEXT,
  transformation VARCHAR(32) NOT NULL DEFAULT 'none',
  version INTEGER NOT NULL DEFAULT 1,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT fk_attribute_mappings_provider FOREIGN KEY (tenant_id, provider_id) REFERENCES identity_providers(tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT chk_attribute_mappings_transform CHECK (transformation IN ('none', 'lowercase', 'uppercase', 'trim'))
);

CREATE INDEX IF NOT EXISTS idx_attribute_mappings_provider ON attribute_mappings (tenant_id, provider_id, enabled);

-- SCIM 2.0 Bearer Tokens
CREATE TABLE IF NOT EXISTS scim_tokens (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name VARCHAR(200) NOT NULL,
  token_prefix VARCHAR(24) NOT NULL,
  token_hash VARCHAR(128) NOT NULL UNIQUE,
  created_by UUID,
  expires_at TIMESTAMPTZ,
  last_used_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scim_tokens_tenant ON scim_tokens (tenant_id);

-- SCIM Idempotency Records
CREATE TABLE IF NOT EXISTS scim_idempotency_records (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  idempotency_key VARCHAR(256) NOT NULL,
  method VARCHAR(16) NOT NULL,
  path VARCHAR(512) NOT NULL,
  response_status INTEGER NOT NULL,
  response_body JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  CONSTRAINT uq_scim_idempotency UNIQUE (tenant_id, idempotency_key, method, path)
);

-- Provisioning History & Reconciliation Tracking
CREATE TABLE IF NOT EXISTS provisioning_history (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  source VARCHAR(32) NOT NULL,
  operation VARCHAR(32) NOT NULL,
  resource_type VARCHAR(32) NOT NULL,
  resource_id UUID,
  external_id VARCHAR(256),
  status VARCHAR(16) NOT NULL,
  error_code VARCHAR(64),
  error_message TEXT,
  correlation_id VARCHAR(128),
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT chk_prov_history_source CHECK (source IN ('SCIM', 'JIT', 'MANUAL')),
  CONSTRAINT chk_prov_history_status CHECK (status IN ('SUCCESS', 'FAILED', 'RETRYABLE'))
);

CREATE INDEX IF NOT EXISTS idx_provisioning_history_tenant_time
  ON provisioning_history (tenant_id, occurred_at DESC);

-- Seed Granular System Permissions
INSERT INTO permissions (id, key, description, scope) VALUES
  ('10000000-0000-4000-8000-000000000001', 'tenant.create', 'Create new enterprise tenants', 'PLATFORM'),
  ('10000000-0000-4000-8000-000000000002', 'tenant.read', 'Read tenant metadata and settings', 'TENANT'),
  ('10000000-0000-4000-8000-000000000003', 'tenant.update', 'Update tenant metadata and settings', 'TENANT'),
  ('10000000-0000-4000-8000-000000000004', 'tenant.delete', 'Suspend or delete tenants', 'PLATFORM'),
  ('10000000-0000-4000-8000-000000000005', 'identity.providers.create', 'Create identity providers', 'TENANT'),
  ('10000000-0000-4000-8000-000000000006', 'identity.providers.read', 'Read identity providers', 'TENANT'),
  ('10000000-0000-4000-8000-000000000007', 'identity.providers.update', 'Update identity providers', 'TENANT'),
  ('10000000-0000-4000-8000-000000000008', 'identity.providers.delete', 'Delete identity providers', 'TENANT'),
  ('10000000-0000-4000-8000-000000000009', 'identity.users.read', 'Read users and profiles', 'TENANT'),
  ('10000000-0000-4000-8000-000000000010', 'identity.users.create', 'Create users', 'TENANT'),
  ('10000000-0000-4000-8000-000000000011', 'identity.users.update', 'Update user profiles and credentials', 'TENANT'),
  ('10000000-0000-4000-8000-000000000012', 'identity.users.deactivate', 'Activate or deactivate users', 'TENANT'),
  ('10000000-0000-4000-8000-000000000013', 'identity.users.provision', 'Provision users and manage provisioning history', 'TENANT'),
  ('10000000-0000-4000-8000-000000000014', 'identity.domains.create', 'Register and delete tenant domains', 'TENANT'),
  ('10000000-0000-4000-8000-000000000015', 'identity.domains.verify', 'Verify and revalidate tenant domains', 'TENANT'),
  ('10000000-0000-4000-8000-000000000016', 'identity.roles.assign', 'Assign and remove user roles', 'TENANT'),
  ('10000000-0000-4000-8000-000000000017', 'identity.permissions.manage', 'Create, update, and delete custom roles and permissions', 'TENANT'),
  ('10000000-0000-4000-8000-000000000018', 'identity.audit.read', 'Read tenant audit and authorization logs', 'TENANT'),
  ('10000000-0000-4000-8000-000000000019', 'identity.sessions.revoke', 'Revoke user sessions', 'TENANT'),
  ('10000000-0000-4000-8000-000000000020', 'identity.scim.manage', 'Manage SCIM tokens and configuration', 'TENANT'),
  ('10000000-0000-4000-8000-000000000021', 'identity.groups.manage', 'Manage groups and group-to-role mappings', 'TENANT'),
  ('10000000-0000-4000-8000-000000000022', 'identity.mappings.manage', 'Manage attribute and group mappings', 'TENANT')
ON CONFLICT (key) DO NOTHING;

-- Seed System Platform & Tenant Roles (tenant_id NULL = global system template)
INSERT INTO roles (id, tenant_id, slug, name, description, scope, is_system) VALUES
  ('20000000-0000-4000-8000-000000000001', NULL, 'platform-super-admin', 'Platform Super Administrator', 'Full platform-wide administrative privileges', 'PLATFORM', TRUE),
  ('20000000-0000-4000-8000-000000000002', NULL, 'platform-admin', 'Platform Administrator', 'Tenant provisioning and platform administration', 'PLATFORM', TRUE),
  ('20000000-0000-4000-8000-000000000003', NULL, 'organization-admin', 'Organization Administrator', 'Full tenant-level administrative privileges', 'TENANT', TRUE),
  ('20000000-0000-4000-8000-000000000004', NULL, 'security-admin', 'Security Administrator', 'Identity providers, domains, audit logs, and session security', 'TENANT', TRUE),
  ('20000000-0000-4000-8000-000000000005', NULL, 'identity-admin', 'Identity Administrator', 'Users, groups, SCIM provisioning, and role assignments', 'TENANT', TRUE),
  ('20000000-0000-4000-8000-000000000006', NULL, 'application-manager', 'Application Manager', 'Identity providers and attribute/group mappings', 'TENANT', TRUE),
  ('20000000-0000-4000-8000-000000000007', NULL, 'regular-user', 'Regular User', 'Standard authenticated tenant user', 'TENANT', TRUE)
ON CONFLICT DO NOTHING;

-- Assign permissions to system roles
INSERT INTO role_permissions (id, role_id, permission_id)
SELECT gen_random_uuid(), '20000000-0000-4000-8000-000000000001', p.id
FROM permissions p
ON CONFLICT (role_id, permission_id) DO NOTHING;

INSERT INTO role_permissions (id, role_id, permission_id)
SELECT gen_random_uuid(), '20000000-0000-4000-8000-000000000002', p.id
FROM permissions p
WHERE p.key IN ('tenant.create', 'tenant.read', 'tenant.update', 'identity.audit.read')
ON CONFLICT (role_id, permission_id) DO NOTHING;

INSERT INTO role_permissions (id, role_id, permission_id)
SELECT gen_random_uuid(), '20000000-0000-4000-8000-000000000003', p.id
FROM permissions p
WHERE p.scope = 'TENANT'
ON CONFLICT (role_id, permission_id) DO NOTHING;

INSERT INTO role_permissions (id, role_id, permission_id)
SELECT gen_random_uuid(), '20000000-0000-4000-8000-000000000004', p.id
FROM permissions p
WHERE p.key IN (
  'tenant.read', 'identity.providers.create', 'identity.providers.read',
  'identity.providers.update', 'identity.providers.delete', 'identity.domains.create',
  'identity.domains.verify', 'identity.audit.read', 'identity.sessions.revoke',
  'identity.users.read', 'identity.users.deactivate'
)
ON CONFLICT (role_id, permission_id) DO NOTHING;

INSERT INTO role_permissions (id, role_id, permission_id)
SELECT gen_random_uuid(), '20000000-0000-4000-8000-000000000005', p.id
FROM permissions p
WHERE p.key IN (
  'tenant.read', 'identity.users.read', 'identity.users.create', 'identity.users.update',
  'identity.users.deactivate', 'identity.users.provision', 'identity.roles.assign',
  'identity.scim.manage', 'identity.groups.manage', 'identity.mappings.manage',
  'identity.sessions.revoke'
)
ON CONFLICT (role_id, permission_id) DO NOTHING;

INSERT INTO role_permissions (id, role_id, permission_id)
SELECT gen_random_uuid(), '20000000-0000-4000-8000-000000000006', p.id
FROM permissions p
WHERE p.key IN (
  'tenant.read', 'identity.providers.read', 'identity.providers.update',
  'identity.mappings.manage', 'identity.groups.manage', 'identity.users.read'
)
ON CONFLICT (role_id, permission_id) DO NOTHING;

INSERT INTO role_permissions (id, role_id, permission_id)
SELECT gen_random_uuid(), '20000000-0000-4000-8000-000000000007', p.id
FROM permissions p
WHERE p.key IN ('tenant.read')
ON CONFLICT (role_id, permission_id) DO NOTHING;

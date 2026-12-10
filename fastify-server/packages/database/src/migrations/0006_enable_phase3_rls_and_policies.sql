-- Migration 0006: Enable and FORCE PostgreSQL Row-Level Security on Phase 3 tables

-- Roles (global system templates have tenant_id IS NULL and are readable across tenants; mutations strictly scoped)
ALTER TABLE roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE roles FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS roles_select_policy ON roles;
CREATE POLICY roles_select_policy ON roles
  FOR SELECT
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id IS NULL
    OR tenant_id = app_current_tenant_uuid()
  );

DROP POLICY IF EXISTS roles_modify_policy ON roles;
CREATE POLICY roles_modify_policy ON roles
  FOR ALL
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR (tenant_id = app_current_tenant_uuid() AND is_system = FALSE)
  )
  WITH CHECK (
    current_setting('app.access_scope', true) = 'platform'
    OR (tenant_id = app_current_tenant_uuid() AND is_system = FALSE)
  );

-- User Roles
ALTER TABLE user_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_roles FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS user_roles_isolation_policy ON user_roles;
CREATE POLICY user_roles_isolation_policy ON user_roles
  FOR ALL
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  )
  WITH CHECK (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  );

-- Groups
ALTER TABLE groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE groups FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS groups_isolation_policy ON groups;
CREATE POLICY groups_isolation_policy ON groups
  FOR ALL
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  )
  WITH CHECK (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  );

-- Group Memberships
ALTER TABLE group_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE group_memberships FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS group_memberships_isolation_policy ON group_memberships;
CREATE POLICY group_memberships_isolation_policy ON group_memberships
  FOR ALL
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  )
  WITH CHECK (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  );

-- Group Role Mappings
ALTER TABLE group_role_mappings ENABLE ROW LEVEL SECURITY;
ALTER TABLE group_role_mappings FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS group_role_mappings_isolation_policy ON group_role_mappings;
CREATE POLICY group_role_mappings_isolation_policy ON group_role_mappings
  FOR ALL
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  )
  WITH CHECK (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  );

-- Attribute Mappings
ALTER TABLE attribute_mappings ENABLE ROW LEVEL SECURITY;
ALTER TABLE attribute_mappings FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS attribute_mappings_isolation_policy ON attribute_mappings;
CREATE POLICY attribute_mappings_isolation_policy ON attribute_mappings
  FOR ALL
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  )
  WITH CHECK (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  );

-- SCIM Tokens
ALTER TABLE scim_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE scim_tokens FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS scim_tokens_select_policy ON scim_tokens;
CREATE POLICY scim_tokens_select_policy ON scim_tokens
  FOR SELECT
  USING (
    current_setting('app.access_scope', true) IN ('platform', 'scim_token_lookup')
    OR tenant_id = app_current_tenant_uuid()
  );

DROP POLICY IF EXISTS scim_tokens_modify_policy ON scim_tokens;
CREATE POLICY scim_tokens_modify_policy ON scim_tokens
  FOR ALL
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  )
  WITH CHECK (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  );

-- SCIM Idempotency Records
ALTER TABLE scim_idempotency_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE scim_idempotency_records FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS scim_idempotency_isolation_policy ON scim_idempotency_records;
CREATE POLICY scim_idempotency_isolation_policy ON scim_idempotency_records
  FOR ALL
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  )
  WITH CHECK (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  );

-- Provisioning History
ALTER TABLE provisioning_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE provisioning_history FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS provisioning_history_isolation_policy ON provisioning_history;
CREATE POLICY provisioning_history_isolation_policy ON provisioning_history
  FOR ALL
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  )
  WITH CHECK (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  );

-- Grant least-privilege runtime permissions to eip_app
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'eip_app') THEN
    GRANT SELECT ON TABLE permissions, role_permissions TO eip_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
      roles,
      role_permissions,
      user_roles,
      groups,
      group_memberships,
      group_role_mappings,
      attribute_mappings,
      scim_tokens,
      scim_idempotency_records,
      provisioning_history
    TO eip_app;
  END IF;
END
$$;

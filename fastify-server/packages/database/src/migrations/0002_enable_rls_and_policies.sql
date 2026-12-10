-- Migration 0002: Enable and FORCE PostgreSQL Row-Level Security (RLS) on tenant-scoped tables

-- Helper function to safely parse current tenant UUID from transaction-local GUC
CREATE OR REPLACE FUNCTION app_current_tenant_uuid()
RETURNS UUID
LANGUAGE sql
STABLE
AS $$
  SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid;
$$;

-- Tenants table RLS
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenants_select_policy ON tenants;
CREATE POLICY tenants_select_policy ON tenants
  FOR SELECT
  USING (
    current_setting('app.access_scope', true) IN ('platform', 'domain_lookup')
    OR id = app_current_tenant_uuid()
  );

DROP POLICY IF EXISTS tenants_modify_policy ON tenants;
CREATE POLICY tenants_modify_policy ON tenants
  FOR ALL
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR id = app_current_tenant_uuid()
  )
  WITH CHECK (
    current_setting('app.access_scope', true) = 'platform'
    OR id = app_current_tenant_uuid()
  );

-- Tenant settings table RLS
ALTER TABLE tenant_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_settings FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_settings_isolation_policy ON tenant_settings;
CREATE POLICY tenant_settings_isolation_policy ON tenant_settings
  FOR ALL
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  )
  WITH CHECK (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  );

-- Tenant domains table RLS
ALTER TABLE tenant_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_domains FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_domains_select_policy ON tenant_domains;
CREATE POLICY tenant_domains_select_policy ON tenant_domains
  FOR SELECT
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR (current_setting('app.access_scope', true) = 'domain_lookup' AND status = 'VERIFIED')
    OR tenant_id = app_current_tenant_uuid()
  );

DROP POLICY IF EXISTS tenant_domains_modify_policy ON tenant_domains;
CREATE POLICY tenant_domains_modify_policy ON tenant_domains
  FOR INSERT
  WITH CHECK (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  );

DROP POLICY IF EXISTS tenant_domains_update_policy ON tenant_domains;
CREATE POLICY tenant_domains_update_policy ON tenant_domains
  FOR UPDATE
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  )
  WITH CHECK (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  );

DROP POLICY IF EXISTS tenant_domains_delete_policy ON tenant_domains;
CREATE POLICY tenant_domains_delete_policy ON tenant_domains
  FOR DELETE
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  );

-- Grant runtime least-privilege permissions to eip_app role when present
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'eip_app') THEN
    GRANT USAGE ON SCHEMA public TO eip_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE tenants, tenant_settings, tenant_domains TO eip_app;
    GRANT EXECUTE ON FUNCTION app_current_tenant_uuid() TO eip_app;
  END IF;
END
$$;

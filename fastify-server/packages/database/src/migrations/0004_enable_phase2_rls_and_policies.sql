-- Migration 0004: Enable and FORCE PostgreSQL Row-Level Security on Phase 2 tables

-- Users
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS users_select_policy ON users;
CREATE POLICY users_select_policy ON users
  FOR SELECT
  USING (
    current_setting('app.access_scope', true) IN ('platform', 'session_lookup')
    OR tenant_id = app_current_tenant_uuid()
  );

DROP POLICY IF EXISTS users_modify_policy ON users;
CREATE POLICY users_modify_policy ON users
  FOR ALL
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  )
  WITH CHECK (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  );

-- Identity Providers
ALTER TABLE identity_providers ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity_providers FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS identity_providers_select_policy ON identity_providers;
CREATE POLICY identity_providers_select_policy ON identity_providers
  FOR SELECT
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR (current_setting('app.access_scope', true) = 'domain_lookup' AND enabled = TRUE)
    OR tenant_id = app_current_tenant_uuid()
  );

DROP POLICY IF EXISTS identity_providers_modify_policy ON identity_providers;
CREATE POLICY identity_providers_modify_policy ON identity_providers
  FOR ALL
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  )
  WITH CHECK (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  );

-- Identity Provider Domains
ALTER TABLE identity_provider_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity_provider_domains FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS idp_domains_select_policy ON identity_provider_domains;
CREATE POLICY idp_domains_select_policy ON identity_provider_domains
  FOR SELECT
  USING (
    current_setting('app.access_scope', true) IN ('platform', 'domain_lookup')
    OR tenant_id = app_current_tenant_uuid()
  );

DROP POLICY IF EXISTS idp_domains_modify_policy ON identity_provider_domains;
CREATE POLICY idp_domains_modify_policy ON identity_provider_domains
  FOR ALL
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  )
  WITH CHECK (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  );

-- External Identities
ALTER TABLE external_identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE external_identities FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS external_identities_isolation_policy ON external_identities;
CREATE POLICY external_identities_isolation_policy ON external_identities
  FOR ALL
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  )
  WITH CHECK (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  );

-- User Sessions
ALTER TABLE user_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_sessions FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS user_sessions_select_policy ON user_sessions;
CREATE POLICY user_sessions_select_policy ON user_sessions
  FOR SELECT
  USING (
    current_setting('app.access_scope', true) IN ('platform', 'session_lookup')
    OR tenant_id = app_current_tenant_uuid()
  );

DROP POLICY IF EXISTS user_sessions_modify_policy ON user_sessions;
CREATE POLICY user_sessions_modify_policy ON user_sessions
  FOR ALL
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  )
  WITH CHECK (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  );

-- Refresh Tokens
ALTER TABLE refresh_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE refresh_tokens FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS refresh_tokens_select_policy ON refresh_tokens;
CREATE POLICY refresh_tokens_select_policy ON refresh_tokens
  FOR SELECT
  USING (
    current_setting('app.access_scope', true) IN ('platform', 'session_lookup')
    OR tenant_id = app_current_tenant_uuid()
  );

DROP POLICY IF EXISTS refresh_tokens_modify_policy ON refresh_tokens;
CREATE POLICY refresh_tokens_modify_policy ON refresh_tokens
  FOR ALL
  USING (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  )
  WITH CHECK (
    current_setting('app.access_scope', true) = 'platform'
    OR tenant_id = app_current_tenant_uuid()
  );

-- Auth Audit Events
ALTER TABLE auth_audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_audit_events FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS auth_audit_events_isolation_policy ON auth_audit_events;
CREATE POLICY auth_audit_events_isolation_policy ON auth_audit_events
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
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
      users,
      identity_providers,
      identity_provider_domains,
      external_identities,
      user_sessions,
      refresh_tokens,
      auth_audit_events
    TO eip_app;
  END IF;
END
$$;

import { boolean, integer, jsonb, pgTable, timestamp, uuid } from 'drizzle-orm/pg-core';
import { tenants } from './tenants.js';

export const tenantSettings = pgTable('tenant_settings', {
  id: uuid('id').primaryKey(),
  tenantId: uuid('tenant_id')
    .notNull()
    .unique()
    .references(() => tenants.id, { onDelete: 'cascade' }),
  allowLocalAuth: boolean('allow_local_auth').notNull().default(true),
  enforceSso: boolean('enforce_sso').notNull().default(false),
  requireMfa: boolean('require_mfa').notNull().default(false),
  allowedAuthMethods: jsonb('allowed_auth_methods')
    .$type<string[]>()
    .notNull()
    .default(['LOCAL', 'OIDC', 'SAML']),
  sessionTtlSeconds: integer('session_ttl_seconds').notNull().default(28800),
  idleTimeoutSeconds: integer('idle_timeout_seconds').notNull().default(1800),
  jitProvisioningEnabled: boolean('jit_provisioning_enabled').notNull().default(false),
  metadata: jsonb('metadata').$type<Record<string, unknown>>().notNull().default({}),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
});

export type TenantSettingsRow = typeof tenantSettings.$inferSelect;
export type NewTenantSettingsRow = typeof tenantSettings.$inferInsert;

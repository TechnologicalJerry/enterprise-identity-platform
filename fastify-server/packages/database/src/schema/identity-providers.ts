import { boolean, jsonb, pgTable, timestamp, unique, uuid, varchar } from 'drizzle-orm/pg-core';
import { tenants } from './tenants.js';

export const identityProviders = pgTable(
  'identity_providers',
  {
    id: uuid('id').primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    name: varchar('name', { length: 200 }).notNull(),
    providerType: varchar('provider_type', { length: 32 }).notNull(),
    protocol: varchar('protocol', { length: 16 }).notNull(),
    enabled: boolean('enabled').notNull().default(true),
    isDefault: boolean('is_default').notNull().default(false),
    issuer: varchar('issuer', { length: 512 }),
    config: jsonb('config').$type<Record<string, unknown>>().notNull().default({}),
    secretRef: varchar('secret_ref', { length: 512 }),
    lastValidatedAt: timestamp('last_validated_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique('uq_identity_providers_tenant_id_id').on(table.tenantId, table.id),
    unique('uq_identity_providers_tenant_name').on(table.tenantId, table.name),
  ],
);

export const identityProviderDomains = pgTable(
  'identity_provider_domains',
  {
    id: uuid('id').primaryKey(),
    tenantId: uuid('tenant_id').notNull(),
    providerId: uuid('provider_id').notNull(),
    domainId: uuid('domain_id').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [unique('uq_idp_domains_tenant_domain').on(table.tenantId, table.domainId)],
);

export type IdentityProviderRow = typeof identityProviders.$inferSelect;
export type NewIdentityProviderRow = typeof identityProviders.$inferInsert;
export type IdentityProviderDomainRow = typeof identityProviderDomains.$inferSelect;
export type NewIdentityProviderDomainRow = typeof identityProviderDomains.$inferInsert;

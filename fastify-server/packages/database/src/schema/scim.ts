import {
  integer,
  jsonb,
  pgTable,
  text,
  timestamp,
  unique,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';
import { tenants } from './tenants.js';

export const groups = pgTable(
  'groups',
  {
    id: uuid('id').primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    externalId: varchar('external_id', { length: 256 }),
    displayName: varchar('display_name', { length: 200 }).notNull(),
    description: text('description'),
    source: varchar('source', { length: 32 }).notNull().default('MANUAL'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique('uq_groups_tenant_name').on(table.tenantId, table.displayName),
    unique('uq_groups_tenant_id_id').on(table.tenantId, table.id),
  ],
);

export const groupMemberships = pgTable(
  'group_memberships',
  {
    id: uuid('id').primaryKey(),
    tenantId: uuid('tenant_id').notNull(),
    groupId: uuid('group_id').notNull(),
    userId: uuid('user_id').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [unique('uq_group_memberships_pair').on(table.tenantId, table.groupId, table.userId)],
);

export const scimTokens = pgTable('scim_tokens', {
  id: uuid('id').primaryKey(),
  tenantId: uuid('tenant_id')
    .notNull()
    .references(() => tenants.id, { onDelete: 'cascade' }),
  name: varchar('name', { length: 200 }).notNull(),
  tokenPrefix: varchar('token_prefix', { length: 24 }).notNull(),
  tokenHash: varchar('token_hash', { length: 128 }).notNull().unique(),
  createdBy: uuid('created_by'),
  expiresAt: timestamp('expires_at', { withTimezone: true }),
  lastUsedAt: timestamp('last_used_at', { withTimezone: true }),
  revokedAt: timestamp('revoked_at', { withTimezone: true }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

export const scimIdempotencyRecords = pgTable(
  'scim_idempotency_records',
  {
    id: uuid('id').primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    idempotencyKey: varchar('idempotency_key', { length: 256 }).notNull(),
    method: varchar('method', { length: 16 }).notNull(),
    path: varchar('path', { length: 512 }).notNull(),
    responseStatus: integer('response_status').notNull(),
    responseBody: jsonb('response_body').$type<Record<string, unknown>>().notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  },
  (table) => [
    unique('uq_scim_idempotency').on(
      table.tenantId,
      table.idempotencyKey,
      table.method,
      table.path,
    ),
  ],
);

export const provisioningHistory = pgTable('provisioning_history', {
  id: uuid('id').primaryKey(),
  tenantId: uuid('tenant_id')
    .notNull()
    .references(() => tenants.id, { onDelete: 'cascade' }),
  source: varchar('source', { length: 32 }).notNull(),
  operation: varchar('operation', { length: 32 }).notNull(),
  resourceType: varchar('resource_type', { length: 32 }).notNull(),
  resourceId: uuid('resource_id'),
  externalId: varchar('external_id', { length: 256 }),
  status: varchar('status', { length: 16 }).notNull(),
  errorCode: varchar('error_code', { length: 64 }),
  errorMessage: text('error_message'),
  correlationId: varchar('correlation_id', { length: 128 }),
  details: jsonb('details').$type<Record<string, unknown>>().notNull().default({}),
  occurredAt: timestamp('occurred_at', { withTimezone: true }).notNull().defaultNow(),
});

export type GroupRow = typeof groups.$inferSelect;
export type GroupMembershipRow = typeof groupMemberships.$inferSelect;
export type ScimTokenRow = typeof scimTokens.$inferSelect;
export type ScimIdempotencyRecordRow = typeof scimIdempotencyRecords.$inferSelect;
export type ProvisioningHistoryRow = typeof provisioningHistory.$inferSelect;

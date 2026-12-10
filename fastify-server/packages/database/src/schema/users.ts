import {
  boolean,
  jsonb,
  pgTable,
  text,
  timestamp,
  unique,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';
import { tenants } from './tenants.js';

export const users = pgTable(
  'users',
  {
    id: uuid('id').primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    email: varchar('email', { length: 320 }).notNull(),
    emailVerified: boolean('email_verified').notNull().default(false),
    displayName: varchar('display_name', { length: 200 }),
    givenName: varchar('given_name', { length: 100 }),
    familyName: varchar('family_name', { length: 100 }),
    externalId: varchar('external_id', { length: 256 }),
    provisionedSource: varchar('provisioned_source', { length: 32 }).notNull().default('MANUAL'),
    scimDeactivatedAt: timestamp('scim_deactivated_at', { withTimezone: true }),
    department: varchar('department', { length: 200 }),
    jobTitle: varchar('job_title', { length: 200 }),
    employeeId: varchar('employee_id', { length: 128 }),
    organization: varchar('organization', { length: 200 }),
    status: varchar('status', { length: 32 }).notNull().default('ACTIVE'),
    passwordHash: text('password_hash'),
    passwordUpdatedAt: timestamp('password_updated_at', { withTimezone: true }),
    lastLoginAt: timestamp('last_login_at', { withTimezone: true }),
    profile: jsonb('profile').$type<Record<string, unknown>>().notNull().default({}),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
    deletedAt: timestamp('deleted_at', { withTimezone: true }),
  },
  (table) => [
    unique('uq_users_tenant_email').on(table.tenantId, table.email),
    unique('uq_users_tenant_id_id').on(table.tenantId, table.id),
  ],
);

export const externalIdentities = pgTable(
  'external_identities',
  {
    id: uuid('id').primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    userId: uuid('user_id').notNull(),
    providerId: uuid('provider_id').notNull(),
    providerSubject: varchar('provider_subject', { length: 512 }).notNull(),
    email: varchar('email', { length: 320 }),
    attributes: jsonb('attributes').$type<Record<string, unknown>>().notNull().default({}),
    lastAuthenticatedAt: timestamp('last_authenticated_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique('uq_external_identities_subject').on(
      table.tenantId,
      table.providerId,
      table.providerSubject,
    ),
  ],
);

export type UserRow = typeof users.$inferSelect;
export type NewUserRow = typeof users.$inferInsert;
export type ExternalIdentityRow = typeof externalIdentities.$inferSelect;
export type NewExternalIdentityRow = typeof externalIdentities.$inferInsert;

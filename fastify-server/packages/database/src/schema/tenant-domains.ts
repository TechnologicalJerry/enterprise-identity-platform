import { sql } from 'drizzle-orm';
import {
  boolean,
  integer,
  pgTable,
  text,
  timestamp,
  unique,
  uniqueIndex,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';
import { tenants } from './tenants.js';

export const tenantDomains = pgTable(
  'tenant_domains',
  {
    id: uuid('id').primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    domainName: varchar('domain_name', { length: 253 }).notNull(),
    isPrimary: boolean('is_primary').notNull().default(false),
    status: varchar('status', { length: 32 }).notNull().default('PENDING'),
    verificationMethod: varchar('verification_method', { length: 32 }).notNull().default('DNS_TXT'),
    verificationRecordName: varchar('verification_record_name', { length: 300 }).notNull(),
    verificationToken: varchar('verification_token', { length: 128 }).notNull(),
    verificationAttempts: integer('verification_attempts').notNull().default(0),
    lastCheckedAt: timestamp('last_checked_at', { withTimezone: true }),
    verifiedAt: timestamp('verified_at', { withTimezone: true }),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    nextRevalidationAt: timestamp('next_revalidation_at', { withTimezone: true }),
    failureReason: text('failure_reason'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique('uq_tenant_domains_tenant_domain').on(table.tenantId, table.domainName),
    uniqueIndex('uq_tenant_domains_verified_domain')
      .on(table.domainName)
      .where(sql`${table.status} = 'VERIFIED'`),
    uniqueIndex('uq_tenant_domains_primary_per_tenant')
      .on(table.tenantId)
      .where(sql`${table.isPrimary} = true`),
  ],
);

export type TenantDomainRow = typeof tenantDomains.$inferSelect;
export type NewTenantDomainRow = typeof tenantDomains.$inferInsert;

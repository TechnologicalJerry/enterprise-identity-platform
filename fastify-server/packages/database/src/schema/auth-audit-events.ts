import { jsonb, pgTable, timestamp, uuid, varchar } from 'drizzle-orm/pg-core';

export const authAuditEvents = pgTable('auth_audit_events', {
  id: uuid('id').primaryKey(),
  tenantId: uuid('tenant_id'),
  actorUserId: uuid('actor_user_id'),
  eventType: varchar('event_type', { length: 64 }).notNull(),
  outcome: varchar('outcome', { length: 16 }).notNull(),
  correlationId: varchar('correlation_id', { length: 128 }),
  ipAddress: varchar('ip_address', { length: 64 }),
  userAgent: varchar('user_agent', { length: 512 }),
  details: jsonb('details').$type<Record<string, unknown>>().notNull().default({}),
  occurredAt: timestamp('occurred_at', { withTimezone: true }).notNull().defaultNow(),
});

export type AuthAuditEventRow = typeof authAuditEvents.$inferSelect;
export type NewAuthAuditEventRow = typeof authAuditEvents.$inferInsert;

import { AsyncLocalStorage } from 'node:async_hooks';
import { TenantIsolationError } from '@eip/shared-kernel';
import type { TrustedTenantContext } from './tenant-context.js';

const tenantStorage = new AsyncLocalStorage<TrustedTenantContext>();

export function runWithTenantContext<T>(context: TrustedTenantContext, fn: () => T): T {
  return tenantStorage.run(context, fn);
}

export function getOptionalTenantContext(): TrustedTenantContext | undefined {
  return tenantStorage.getStore();
}

export function requireTenantContext(): TrustedTenantContext {
  const ctx = tenantStorage.getStore();
  if (!ctx) {
    throw new TenantIsolationError('Trusted tenant context is required for this operation');
  }
  return ctx;
}

import { AsyncLocalStorage } from 'node:async_hooks';

export interface RequestContext {
  readonly requestId: string;
  readonly correlationId: string;
  readonly tenantId?: string | undefined;
  readonly actorId?: string | undefined;
}

const requestContextStorage = new AsyncLocalStorage<RequestContext>();

export function runWithRequestContext<T>(context: RequestContext, fn: () => T): T {
  return requestContextStorage.run(context, fn);
}

export function enterRequestContext(context: RequestContext): void {
  requestContextStorage.enterWith(context);
}

export function getRequestContext(): RequestContext | undefined {
  return requestContextStorage.getStore();
}

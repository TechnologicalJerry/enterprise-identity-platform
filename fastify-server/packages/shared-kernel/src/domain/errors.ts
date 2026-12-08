export interface ErrorDetails {
  readonly field?: string | undefined;
  readonly reason?: string | undefined;
  readonly metadata?: Record<string, unknown> | undefined;
}

export abstract class AppError extends Error {
  public abstract readonly statusCode: number;
  public abstract readonly code: string;
  public readonly details?: readonly ErrorDetails[] | Record<string, unknown> | undefined;
  public readonly isOperational: boolean;

  protected constructor(
    message: string,
    options?: {
      details?: readonly ErrorDetails[] | Record<string, unknown> | undefined;
      cause?: unknown;
      isOperational?: boolean | undefined;
    },
  ) {
    super(message, { cause: options?.cause });
    this.name = new.target.name;
    this.details = options?.details;
    this.isOperational = options?.isOperational ?? true;
    Error.captureStackTrace(this, new.target);
  }
}

export class ValidationError extends AppError {
  public readonly statusCode = 400;
  public readonly code = 'VALIDATION_ERROR';

  public constructor(
    message = 'Validation failed',
    details?: readonly ErrorDetails[] | Record<string, unknown>,
  ) {
    super(message, { details });
  }
}

export class UnauthorizedError extends AppError {
  public readonly statusCode = 401;
  public readonly code = 'UNAUTHORIZED';

  public constructor(message = 'Authentication is required') {
    super(message);
  }
}

export class ForbiddenError extends AppError {
  public readonly statusCode = 403;
  public readonly code = 'FORBIDDEN';

  public constructor(message = 'You do not have permission to perform this action') {
    super(message);
  }
}

export class TenantIsolationError extends AppError {
  public readonly statusCode = 403;
  public readonly code = 'TENANT_ISOLATION_VIOLATION';

  public constructor(message = 'Cross-tenant access or invalid tenant context rejected') {
    super(message);
  }
}

export class NotFoundError extends AppError {
  public readonly statusCode = 404;
  public readonly code = 'NOT_FOUND';

  public constructor(resource: string, identifier?: string) {
    super(identifier ? `${resource} '${identifier}' was not found` : `${resource} was not found`);
  }
}

export class ConflictError extends AppError {
  public readonly statusCode = 409;
  public readonly code = 'CONFLICT';

  public constructor(message: string, details?: Record<string, unknown>) {
    super(message, { details });
  }
}

export class DomainRuleError extends AppError {
  public readonly statusCode = 422;
  public readonly code = 'DOMAIN_RULE_VIOLATION';

  public constructor(message: string, details?: Record<string, unknown>) {
    super(message, { details });
  }
}

export class ExternalDependencyError extends AppError {
  public readonly statusCode = 502;
  public readonly code = 'EXTERNAL_DEPENDENCY_ERROR';

  public constructor(serviceName: string, message: string, cause?: unknown) {
    super(`${serviceName}: ${message}`, { cause });
  }
}

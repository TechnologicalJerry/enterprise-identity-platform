import { getRequestContext } from '@eip/shared-kernel';
import pino, { type Logger, type LoggerOptions } from 'pino';

export interface CreateLoggerOptions {
  readonly serviceName: string;
  readonly level?: 'fatal' | 'error' | 'warn' | 'info' | 'debug' | 'trace' | 'silent' | undefined;
  readonly pretty?: boolean | undefined;
}

const REDACTED_PATHS = [
  'req.headers.authorization',
  'req.headers.cookie',
  'req.headers["x-platform-api-key"]',
  'req.headers["x-vault-token"]',
  'headers.authorization',
  'headers.cookie',
  'password',
  'clientSecret',
  'privateKey',
  'token',
  'secret',
  'verificationToken',
];

export function createLoggerOptions(options: CreateLoggerOptions): LoggerOptions {
  const baseOptions: LoggerOptions = {
    name: options.serviceName,
    level: options.level ?? 'info',
    redact: {
      paths: REDACTED_PATHS,
      censor: '[REDACTED]',
    },
    mixin() {
      const ctx = getRequestContext();
      if (!ctx) return {};
      return {
        requestId: ctx.requestId,
        correlationId: ctx.correlationId,
        ...(ctx.tenantId ? { tenantId: ctx.tenantId } : {}),
        ...(ctx.actorId ? { actorId: ctx.actorId } : {}),
      };
    },
    timestamp: pino.stdTimeFunctions.isoTime,
  };

  if (options.pretty) {
    return {
      ...baseOptions,
      transport: {
        target: 'pino-pretty',
        options: {
          colorize: true,
          translateTime: 'SYS:standard',
          ignore: 'pid,hostname',
        },
      },
    };
  }

  return baseOptions;
}

export function createLogger(options: CreateLoggerOptions): Logger {
  return pino(createLoggerOptions(options));
}

export type AppLogger = Logger;

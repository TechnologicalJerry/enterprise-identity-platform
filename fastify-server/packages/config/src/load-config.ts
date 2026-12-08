import type { z } from 'zod';
import { baseEnvSchema, type BaseEnv } from './env.schema.js';

export class EnvironmentValidationError extends Error {
  public readonly issues: readonly z.core.$ZodIssue[];

  public constructor(message: string, issues: readonly z.core.$ZodIssue[]) {
    super(message);
    this.name = 'EnvironmentValidationError';
    this.issues = issues;
  }
}

export function loadConfig<TSchema extends z.ZodType = typeof baseEnvSchema>(
  schema: TSchema = baseEnvSchema as unknown as TSchema,
  envSource: Record<string, string | undefined> = process.env,
): z.infer<TSchema> {
  const parsed = schema.safeParse(envSource);
  if (!parsed.success) {
    const formatted = parsed.error.issues
      .map((issue) => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
      .join('; ');
    throw new EnvironmentValidationError(
      `Invalid environment configuration: ${formatted}`,
      parsed.error.issues,
    );
  }
  return parsed.data;
}

export function parseCorsOrigins(corsOrigins: string): string[] {
  return corsOrigins
    .split(',')
    .map((origin) => origin.trim())
    .filter((origin) => origin.length > 0);
}

export type AppConfig = BaseEnv;

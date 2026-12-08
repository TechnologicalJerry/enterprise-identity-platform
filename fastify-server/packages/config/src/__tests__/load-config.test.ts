import { describe, expect, it } from 'vitest';
import { EnvironmentValidationError, loadConfig } from '../load-config.js';
import { baseEnvSchema } from '../env.schema.js';

describe('Environment Configuration Loader', () => {
  it('validates and coerces valid environment variables', () => {
    const config = loadConfig(baseEnvSchema, {
      NODE_ENV: 'test',
      PORT: '4100',
      LOG_PRETTY: 'true',
      PLATFORM_ADMIN_API_KEY: 'test-platform-admin-key-32-chars!!',
      DATABASE_URL: 'postgres://eip_app:secret@localhost:5432/enterprise_identity',
      REDIS_URL: 'redis://localhost:6379/0',
      OPENBAO_ENABLED: 'false',
    });

    expect(config.PORT).toBe(4100);
    expect(config.LOG_PRETTY).toBe(true);
    expect(config.OPENBAO_ENABLED).toBe(false);
  });

  it('throws EnvironmentValidationError when required keys are missing', () => {
    expect(() =>
      loadConfig(baseEnvSchema, {
        NODE_ENV: 'test',
      }),
    ).toThrow(EnvironmentValidationError);
  });
});

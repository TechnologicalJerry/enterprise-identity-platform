import { baseEnvSchema, loadConfig, type BaseEnv } from '@eip/config';

export type TenantServiceEnv = BaseEnv;

export function loadTenantServiceEnv(
  source: Record<string, string | undefined> = process.env,
): TenantServiceEnv {
  return loadConfig(baseEnvSchema, source);
}

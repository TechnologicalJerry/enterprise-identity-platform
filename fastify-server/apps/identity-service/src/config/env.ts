import { baseEnvSchema, loadConfig, type BaseEnv } from '@eip/config';

export type IdentityServiceEnv = BaseEnv;

export function loadIdentityServiceEnv(
  source: Record<string, string | undefined> = process.env,
): IdentityServiceEnv {
  return loadConfig(baseEnvSchema, source);
}

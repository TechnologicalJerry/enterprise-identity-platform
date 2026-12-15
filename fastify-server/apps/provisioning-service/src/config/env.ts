import { baseEnvSchema, loadConfig, type BaseEnv } from '@eip/config';

export type ProvisioningServiceEnv = BaseEnv;

export function loadProvisioningServiceEnv(
  source: Record<string, string | undefined> = process.env,
): ProvisioningServiceEnv {
  return loadConfig(baseEnvSchema, source);
}

import { baseEnvSchema, loadConfig, type BaseEnv } from '@eip/config';

export type FederationServiceEnv = BaseEnv;

export function loadFederationServiceEnv(
  source: Record<string, string | undefined> = process.env,
): FederationServiceEnv {
  return loadConfig(baseEnvSchema, source);
}

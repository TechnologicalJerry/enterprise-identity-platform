import { baseEnvSchema, loadConfig, type BaseEnv } from '@eip/config';

export type AuthorizationServiceEnv = BaseEnv;

export function loadAuthorizationServiceEnv(
  source: Record<string, string | undefined> = process.env,
): AuthorizationServiceEnv {
  return loadConfig(baseEnvSchema, source);
}

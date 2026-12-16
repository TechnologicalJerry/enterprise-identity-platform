import { baseEnvSchema, loadConfig, type BaseEnv } from '@eip/config';

export type ApiGatewayEnv = BaseEnv;

export function loadGatewayEnv(
  source: Record<string, string | undefined> = process.env,
): ApiGatewayEnv {
  return loadConfig(baseEnvSchema, source);
}

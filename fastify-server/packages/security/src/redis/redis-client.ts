import { Redis } from 'ioredis';

export interface RedisClientConfig {
  readonly url: string;
  readonly keyPrefix?: string | undefined;
}

export interface RedisHealthStatus {
  readonly healthy: boolean;
  readonly latencyMs: number;
  readonly error?: string | undefined;
}

export function createRedisClient(config: RedisClientConfig): Redis {
  return new Redis(config.url, {
    maxRetriesPerRequest: 3,
    enableReadyCheck: true,
    lazyConnect: false,
    ...(config.keyPrefix ? { keyPrefix: config.keyPrefix } : {}),
  });
}

export async function checkRedisHealth(client: Redis): Promise<RedisHealthStatus> {
  const start = Date.now();
  try {
    const pong: string = await client.ping();
    return {
      healthy: pong === 'PONG',
      latencyMs: Date.now() - start,
    };
  } catch (err) {
    return {
      healthy: false,
      latencyMs: Date.now() - start,
      error: err instanceof Error ? err.message : 'Unknown Redis error',
    };
  }
}

export async function closeRedisClient(client: Redis): Promise<void> {
  if (client.status === 'end') return;
  await client.quit();
}

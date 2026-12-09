import type { Redis } from 'ioredis';

export interface EphemeralStorePort {
  set(key: string, value: string, ttlSeconds: number): Promise<void>;
  get(key: string): Promise<string | null>;
  consume(key: string): Promise<string | null>;
  setIfAbsent(key: string, value: string, ttlSeconds: number): Promise<boolean>;
  delete(key: string): Promise<void>;
}

export class RedisEphemeralStore implements EphemeralStorePort {
  public constructor(private readonly redis: Redis) {}

  public async set(key: string, value: string, ttlSeconds: number): Promise<void> {
    await this.redis.set(key, value, 'EX', ttlSeconds);
  }

  public async get(key: string): Promise<string | null> {
    return this.redis.get(key);
  }

  public async consume(key: string): Promise<string | null> {
    return this.redis.getdel(key);
  }

  public async setIfAbsent(key: string, value: string, ttlSeconds: number): Promise<boolean> {
    const result = await this.redis.set(key, value, 'EX', ttlSeconds, 'NX');
    return result === 'OK';
  }

  public async delete(key: string): Promise<void> {
    await this.redis.del(key);
  }
}

export class InMemoryEphemeralStore implements EphemeralStorePort {
  private readonly entries = new Map<string, { value: string; expiresAtMs: number }>();

  private getValid(key: string): string | null {
    const entry = this.entries.get(key);
    if (!entry) return null;
    if (Date.now() >= entry.expiresAtMs) {
      this.entries.delete(key);
      return null;
    }
    return entry.value;
  }

  public async set(key: string, value: string, ttlSeconds: number): Promise<void> {
    this.entries.set(key, { value, expiresAtMs: Date.now() + ttlSeconds * 1000 });
  }

  public async get(key: string): Promise<string | null> {
    return this.getValid(key);
  }

  public async consume(key: string): Promise<string | null> {
    const val = this.getValid(key);
    this.entries.delete(key);
    return val;
  }

  public async setIfAbsent(key: string, value: string, ttlSeconds: number): Promise<boolean> {
    if (this.getValid(key) !== null) return false;
    this.entries.set(key, { value, expiresAtMs: Date.now() + ttlSeconds * 1000 });
    return true;
  }

  public async delete(key: string): Promise<void> {
    this.entries.delete(key);
  }
}

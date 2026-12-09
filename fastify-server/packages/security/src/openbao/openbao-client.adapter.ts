import { ExternalDependencyError } from '@eip/shared-kernel';
import type { SecretHealthStatus, SecretsManagerPort } from './secrets-manager.port.js';

export interface OpenBaoConfig {
  readonly enabled: boolean;
  readonly address: string;
  readonly token?: string | undefined;
  readonly kvMount: string;
  readonly timeoutMs: number;
}

interface KvV2ReadResponse {
  readonly data?: {
    readonly data?: Record<string, string>;
  };
}

interface SysHealthResponse {
  readonly initialized?: boolean;
  readonly sealed?: boolean;
}

export class OpenBaoClientAdapter implements SecretsManagerPort {
  private readonly baseUrl: string;
  private readonly token?: string | undefined;
  private readonly kvMount: string;
  private readonly timeoutMs: number;
  private readonly enabled: boolean;

  public constructor(config: OpenBaoConfig) {
    this.enabled = config.enabled;
    this.baseUrl = config.address.replace(/\/+$/, '');
    this.token = config.token;
    this.kvMount = config.kvMount.replace(/^\/+|\/+$/g, '');
    this.timeoutMs = config.timeoutMs;
  }

  private assertEnabled(): void {
    if (!this.enabled) {
      throw new ExternalDependencyError('OpenBao', 'Secrets manager is disabled by configuration');
    }
    if (!this.token) {
      throw new ExternalDependencyError('OpenBao', 'OPENBAO_TOKEN is not configured');
    }
  }

  private sanitizePath(path: string): string {
    const trimmed = path.replace(/^\/+|\/+$/g, '');
    if (!trimmed || trimmed.includes('..')) {
      throw new ExternalDependencyError('OpenBao', 'Invalid secret path');
    }
    return trimmed;
  }

  private buildHeaders(): Record<string, string> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    if (this.token) {
      headers['X-Vault-Token'] = this.token;
    }
    return headers;
  }

  public async readSecret(path: string): Promise<Record<string, string> | null> {
    this.assertEnabled();
    const cleanPath = this.sanitizePath(path);
    const url = `${this.baseUrl}/v1/${this.kvMount}/data/${cleanPath}`;

    try {
      const response = await fetch(url, {
        method: 'GET',
        headers: this.buildHeaders(),
        signal: AbortSignal.timeout(this.timeoutMs),
      });

      if (response.status === 404) {
        return null;
      }

      if (!response.ok) {
        throw new ExternalDependencyError(
          'OpenBao',
          `Failed to read secret (HTTP ${response.status})`,
        );
      }

      const body = (await response.json()) as KvV2ReadResponse;
      return body.data?.data ?? null;
    } catch (err) {
      if (err instanceof ExternalDependencyError) throw err;
      throw new ExternalDependencyError('OpenBao', 'Failed to communicate with OpenBao', err);
    }
  }

  public async writeSecret(path: string, data: Record<string, string>): Promise<void> {
    this.assertEnabled();
    const cleanPath = this.sanitizePath(path);
    const url = `${this.baseUrl}/v1/${this.kvMount}/data/${cleanPath}`;

    try {
      const response = await fetch(url, {
        method: 'POST',
        headers: this.buildHeaders(),
        body: JSON.stringify({ data }),
        signal: AbortSignal.timeout(this.timeoutMs),
      });

      if (!response.ok) {
        throw new ExternalDependencyError(
          'OpenBao',
          `Failed to write secret (HTTP ${response.status})`,
        );
      }
    } catch (err) {
      if (err instanceof ExternalDependencyError) throw err;
      throw new ExternalDependencyError('OpenBao', 'Failed to communicate with OpenBao', err);
    }
  }

  public async deleteSecret(path: string): Promise<void> {
    this.assertEnabled();
    const cleanPath = this.sanitizePath(path);
    const url = `${this.baseUrl}/v1/${this.kvMount}/metadata/${cleanPath}`;

    try {
      const response = await fetch(url, {
        method: 'DELETE',
        headers: this.buildHeaders(),
        signal: AbortSignal.timeout(this.timeoutMs),
      });

      if (response.status !== 404 && !response.ok) {
        throw new ExternalDependencyError(
          'OpenBao',
          `Failed to delete secret (HTTP ${response.status})`,
        );
      }
    } catch (err) {
      if (err instanceof ExternalDependencyError) throw err;
      throw new ExternalDependencyError('OpenBao', 'Failed to communicate with OpenBao', err);
    }
  }

  public async healthCheck(): Promise<SecretHealthStatus> {
    if (!this.enabled) {
      return { enabled: false, healthy: true };
    }

    const url = `${this.baseUrl}/v1/sys/health`;
    try {
      const response = await fetch(url, {
        method: 'GET',
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      const body = (await response.json().catch(() => ({}))) as SysHealthResponse;
      // OpenBao returns 200 (initialized, unsealed, active) or 429 (standby); 501/503 mean uninitialized/sealed
      const healthy = response.status === 200 || response.status === 429;
      return {
        enabled: true,
        healthy,
        initialized: body.initialized,
        sealed: body.sealed,
        ...(healthy ? {} : { error: `OpenBao sys/health returned HTTP ${response.status}` }),
      };
    } catch (err) {
      return {
        enabled: true,
        healthy: false,
        error: err instanceof Error ? err.message : 'OpenBao unreachable',
      };
    }
  }
}

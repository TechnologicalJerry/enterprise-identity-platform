export interface SecretHealthStatus {
  readonly enabled: boolean;
  readonly healthy: boolean;
  readonly initialized?: boolean | undefined;
  readonly sealed?: boolean | undefined;
  readonly error?: string | undefined;
}

export interface SecretsManagerPort {
  readSecret(path: string): Promise<Record<string, string> | null>;
  writeSecret(path: string, data: Record<string, string>): Promise<void>;
  deleteSecret(path: string): Promise<void>;
  healthCheck(): Promise<SecretHealthStatus>;
}

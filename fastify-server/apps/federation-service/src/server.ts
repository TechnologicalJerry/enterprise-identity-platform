import { ExternalDependencyError } from '@eip/shared-kernel';
import { loadFederationServiceEnv } from './config/env.js';
import { buildFederationServiceApp } from './app.js';

async function start(): Promise<void> {
  const env = loadFederationServiceEnv();
  const { app } = await buildFederationServiceApp({
    env,
    loginBridge: {
      async completeFederatedLogin() {
        throw new ExternalDependencyError(
          'identity-service',
          'Standalone federation-service requires an identity-service RPC bridge',
        );
      },
      async revokeSessionsByProviderSubject() {
        return 0;
      },
    },
    auditWriter: {
      async record() {
        return;
      },
    },
  });

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    app.log.info({ signal }, 'Shutting down federation-service gracefully');
    try {
      await app.close();
      process.exit(0);
    } catch (err) {
      app.log.error({ err }, 'Error during federation-service shutdown');
      process.exit(1);
    }
  };

  process.on('SIGINT', () => {
    void shutdown('SIGINT');
  });
  process.on('SIGTERM', () => {
    void shutdown('SIGTERM');
  });

  await app.listen({
    host: env.HOST,
    port: env.FEDERATION_SERVICE_PORT,
  });
}

start().catch((err: unknown) => {
  console.error('Failed to start federation-service:', err);
  process.exit(1);
});

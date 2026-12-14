import { loadIdentityServiceEnv } from './config/env.js';
import { buildIdentityServiceApp } from './app.js';

async function start(): Promise<void> {
  const env = loadIdentityServiceEnv();
  const { app } = await buildIdentityServiceApp({ env });

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    app.log.info({ signal }, 'Shutting down identity-service gracefully');
    try {
      await app.close();
      process.exit(0);
    } catch (err) {
      app.log.error({ err }, 'Error during identity-service shutdown');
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
    port: env.IDENTITY_SERVICE_PORT,
  });
}

start().catch((err: unknown) => {
  console.error('Failed to start identity-service:', err);
  process.exit(1);
});

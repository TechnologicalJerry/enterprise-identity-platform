import { loadTenantServiceEnv } from './config/env.js';
import { buildTenantServiceApp } from './app.js';

async function start(): Promise<void> {
  const env = loadTenantServiceEnv();
  const { app } = await buildTenantServiceApp({ env });

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    app.log.info({ signal }, 'Shutting down tenant-service gracefully');
    try {
      await app.close();
      process.exit(0);
    } catch (err) {
      app.log.error({ err }, 'Error during tenant-service shutdown');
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
    port: env.TENANT_SERVICE_PORT,
  });
}

start().catch((err: unknown) => {
  console.error('Failed to start tenant-service:', err);
  process.exit(1);
});

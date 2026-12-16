import { loadProvisioningServiceEnv } from './config/env.js';
import { buildProvisioningServiceApp } from './app.js';

async function start(): Promise<void> {
  const env = loadProvisioningServiceEnv();
  const { app } = await buildProvisioningServiceApp({ env });

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    app.log.info({ signal }, 'Shutting down provisioning-service gracefully');
    try {
      await app.close();
      process.exit(0);
    } catch (err) {
      app.log.error({ err }, 'Error during provisioning-service shutdown');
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
    port: Number(process.env['PROVISIONING_SERVICE_PORT'] ?? 4005),
  });
}

start().catch((err: unknown) => {
  console.error('Failed to start provisioning-service:', err);
  process.exit(1);
});

import { loadAuthorizationServiceEnv } from './config/env.js';
import { buildAuthorizationServiceApp } from './app.js';

async function start(): Promise<void> {
  const env = loadAuthorizationServiceEnv();
  const { app } = await buildAuthorizationServiceApp({ env });

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    app.log.info({ signal }, 'Shutting down authorization-service gracefully');
    try {
      await app.close();
      process.exit(0);
    } catch (err) {
      app.log.error({ err }, 'Error during authorization-service shutdown');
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
    port: Number(process.env['AUTHORIZATION_SERVICE_PORT'] ?? 4004),
  });
}

start().catch((err: unknown) => {
  console.error('Failed to start authorization-service:', err);
  process.exit(1);
});

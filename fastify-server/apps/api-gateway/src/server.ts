import { loadGatewayEnv } from './config/env.js';
import { buildGatewayApp } from './app.js';

async function start(): Promise<void> {
  const env = loadGatewayEnv();
  const { app } = await buildGatewayApp({ env });

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    app.log.info({ signal }, 'Graceful shutdown initiated');
    try {
      await app.close();
      app.log.info('API Gateway closed cleanly');
      process.exit(0);
    } catch (err) {
      app.log.error({ err }, 'Error during graceful shutdown');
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
    port: env.PORT,
  });
}

start().catch((err: unknown) => {
  console.error('Failed to start API Gateway:', err);
  process.exit(1);
});

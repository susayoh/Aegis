import { startDummyUpstream } from '../test/integration/dummy-upstream.js';

const webPort = Number(process.env.DEMO_WEB_PORT) || 3000;
const apiPort = Number(process.env.DEMO_API_PORT) || 3001;

async function main(): Promise<void> {
  const web = await startDummyUpstream('web', webPort);
  const api = await startDummyUpstream('api', apiPort);

  process.stdout.write(
    `Dummy upstreams ready:\n  web: ${web.url}\n  api: ${api.url}\n`,
  );

  const shutdown = async () => {
    await Promise.all([web.close(), api.close()]);
    process.exit(0);
  };

  process.on('SIGINT', () => void shutdown());
  process.on('SIGTERM', () => void shutdown());
}

main().catch((err: Error) => {
  process.stderr.write(`Failed to start dummy upstreams: ${err.message}\n`);
  process.exit(1);
});

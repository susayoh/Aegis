#!/usr/bin/env node
import path from 'node:path';
import { loadConfigFromFile, loadConfigFromObject } from './config/loader.js';
import { ConfigManager } from './config/manager.js';
import { AegisServer, PACKAGE_VERSION } from './proxy/server.js';

function printUsage(): void {
  process.stdout.write(`Aegis v${PACKAGE_VERSION} - Reverse Proxy & Web Application Firewall

Usage:
  aegis start --config <path>     Start Aegis with a JSON or YAML config file
  aegis validate --config <path>  Validate a config file and exit
  aegis version                   Print version
  aegis help                      Show this message

Environment overrides:
  AEGIS_HOST, AEGIS_PORT, AEGIS_UPSTREAM_URL, AEGIS_MODE (enforce|monitor),
  AEGIS_TRUST_PROXY, AEGIS_TRUSTED_PROXIES, AEGIS_ADMIN_ENABLED,
  AEGIS_ADMIN_PREFIX, AEGIS_ADMIN_AUTH_ENABLED, AEGIS_ADMIN_API_KEY,
  AEGIS_ADMIN_BASIC_USER, AEGIS_ADMIN_BASIC_PASS, AEGIS_ACCESS_LOG_FILE,
  AEGIS_SECURITY_LOG_FILE, AEGIS_LOG_LEVEL, AEGIS_HOT_RELOAD
`);
}

function getArgValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  const prefix = `${flag}=`;
  const eqArg = args.find((a) => a.startsWith(prefix));
  return eqArg ? eqArg.slice(prefix.length) : undefined;
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const command = args[0] ?? 'start';

  if (command === 'help' || command === '--help' || command === '-h') {
    printUsage();
    return;
  }

  if (command === 'version' || command === '--version' || command === '-v') {
    process.stdout.write(`${PACKAGE_VERSION}\n`);
    return;
  }

  const configPath = getArgValue(args, '--config') ?? getArgValue(args, '-c') ?? process.env.AEGIS_CONFIG;

  if (command === 'validate') {
    if (!configPath) {
      process.stderr.write('Error: --config <path> is required for validate\n');
      process.exitCode = 1;
      return;
    }
    const cfg = loadConfigFromFile(configPath);
    process.stdout.write(
      `Config valid: ${path.resolve(configPath)} (${Object.keys(cfg.upstreams).length} upstreams, ${cfg.routes.length} routes, mode=${cfg.security.mode})\n`,
    );
    return;
  }

  if (command !== 'start') {
    process.stderr.write(`Unknown command: ${command}\n`);
    printUsage();
    process.exitCode = 1;
    return;
  }

  let configManager: ConfigManager;
  if (configPath) {
    configManager = ConfigManager.fromFile(configPath);
  } else if (process.env.AEGIS_UPSTREAM_URL) {
    const cfg = loadConfigFromObject({});
    configManager = new ConfigManager(cfg);
  } else {
    process.stderr.write(
      'Error: provide --config <path> (or set AEGIS_CONFIG / AEGIS_UPSTREAM_URL)\n',
    );
    process.exitCode = 1;
    return;
  }

  const server = new AegisServer({ configManager });
  let stopping = false;

  const shutdown = async (signal: string) => {
    if (stopping) return;
    stopping = true;
    server.logger.logSystem('info', `Received ${signal}, shutting down gracefully...`);
    await server.stop();
    process.exit(0);
  };

  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));

  await server.start();
}

main().catch((err: Error) => {
  process.stderr.write(`Aegis fatal error: ${err.message}\n`);
  process.exitCode = 1;
});

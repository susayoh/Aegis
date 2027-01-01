import crypto from 'node:crypto';
import type http from 'node:http';
import type { AegisConfig } from '../config/schema.js';

export type AdminAuthConfig = AegisConfig['admin']['auth'];

export interface AuthResult {
  authenticated: boolean;
  method?: 'apiKey' | 'basic' | 'disabled';
  principal?: string;
  challengeHeader?: string;
}

function timingSafeEqualString(a: string, b: string): boolean {
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function extractApiKey(headers: http.IncomingHttpHeaders): string | null {
  const xApiKey = headers['x-api-key'];
  if (typeof xApiKey === 'string' && xApiKey.length > 0) {
    return xApiKey.trim();
  }
  const authHeader = headers.authorization;
  if (typeof authHeader === 'string') {
    const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
    if (match && match[1]) {
      return match[1].trim();
    }
  }
  return null;
}

function extractBasicCreds(headers: http.IncomingHttpHeaders): { username: string; password: string } | null {
  const authHeader = headers.authorization;
  if (typeof authHeader !== 'string') return null;
  const match = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(authHeader.trim());
  if (!match || !match[1]) return null;

  let decoded: string;
  try {
    decoded = Buffer.from(match[1], 'base64').toString('utf8');
  } catch {
    return null;
  }

  const colonIdx = decoded.indexOf(':');
  if (colonIdx === -1) return null;
  return {
    username: decoded.slice(0, colonIdx),
    password: decoded.slice(colonIdx + 1),
  };
}

export function verifyAdminAuth(
  headers: http.IncomingHttpHeaders,
  config: AdminAuthConfig,
): AuthResult {
  if (!config.enabled) {
    return { authenticated: true, method: 'disabled' };
  }

  const realm = config.realm.replace(/"/g, "'");
  const challengeHeader = `Basic realm="${realm}", Bearer realm="${realm}"`;

  const tryApiKey = config.mode === 'any' || config.mode === 'apiKey';
  const tryBasic = config.mode === 'any' || config.mode === 'basic';

  if (tryApiKey && config.apiKeys.length > 0) {
    const provided = extractApiKey(headers);
    if (provided !== null) {
      let matched = false;
      for (const expected of config.apiKeys) {
        if (timingSafeEqualString(provided, expected)) {
          matched = true;
        }
      }
      if (matched) {
        return { authenticated: true, method: 'apiKey', principal: 'api-key' };
      }
    }
  }

  if (tryBasic && config.basicUsers.length > 0) {
    const creds = extractBasicCreds(headers);
    if (creds !== null) {
      let matchedUser: string | null = null;
      for (const user of config.basicUsers) {
        const userOk = timingSafeEqualString(creds.username, user.username);
        const passOk = timingSafeEqualString(creds.password, user.password);
        if (userOk && passOk) {
          matchedUser = user.username;
        }
      }
      if (matchedUser !== null) {
        return { authenticated: true, method: 'basic', principal: matchedUser };
      }
    }
  }

  return { authenticated: false, challengeHeader };
}

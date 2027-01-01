import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';
import type { AddressInfo } from 'node:net';

export interface RawHttpResponse {
  statusCode: number;
  statusLine: string;
  headers: Record<string, string>;
  body: string;
  raw: string;
}

/**
 * Sends a raw HTTP/1.1 request over TCP so tests can transmit payloads that
 * Node's fetch()/http.request() would reject or normalize (e.g. malformed %,
 * smuggling TE+CL headers, duplicate Host headers, oversized headers, CRLF).
 */
export function sendRawHttpRequest(
  port: number,
  rawRequest: string,
  host = '127.0.0.1',
  timeoutMs = 5000,
): Promise<RawHttpResponse> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host, port });
    const chunks: Buffer[] = [];

    socket.setTimeout(timeoutMs);
    socket.on('connect', () => {
      socket.write(rawRequest);
    });
    socket.on('data', (chunk) => {
      chunks.push(chunk);
    });
    socket.on('end', () => {
      const raw = Buffer.concat(chunks).toString('latin1');
      const sepIdx = raw.indexOf('\r\n\r\n');
      const head = sepIdx === -1 ? raw : raw.slice(0, sepIdx);
      const body = sepIdx === -1 ? '' : raw.slice(sepIdx + 4);
      const lines = head.split('\r\n');
      const statusLine = lines[0] ?? '';
      const statusMatch = /^HTTP\/\d\.\d\s+(\d{3})/.exec(statusLine);
      const statusCode = statusMatch ? Number.parseInt(statusMatch[1]!, 10) : 0;
      const headers: Record<string, string> = {};
      for (const line of lines.slice(1)) {
        const idx = line.indexOf(':');
        if (idx === -1) continue;
        headers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
      }
      resolve({ statusCode, statusLine, headers, body, raw });
    });
    socket.on('timeout', () => {
      socket.destroy();
      reject(new Error('Raw HTTP request timed out'));
    });
    socket.on('error', reject);
  });
}

export interface SimpleHttpResult {
  statusCode: number;
  headers: http.IncomingHttpHeaders;
  body: string;
}

export function httpRequest(options: {
  url: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string | Buffer;
  timeoutMs?: number;
}): Promise<SimpleHttpResult> {
  const parsed = new URL(options.url);
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || 80,
        path: `${parsed.pathname}${parsed.search}`,
        method: options.method ?? 'GET',
        headers: options.headers,
        timeout: options.timeoutMs ?? 5000,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('timeout', () => req.destroy(new Error('HTTP request timed out')));
    req.on('error', reject);
    if (options.body !== undefined) {
      req.write(options.body);
    }
    req.end();
  });
}

/**
 * Minimal RFC 6455 text-frame WebSocket client helper for verifying WS upgrade passthrough.
 */
export async function wsEchoRoundTrip(
  port: number,
  path: string,
  message: string,
  headers: Record<string, string> = {},
): Promise<{ statusCode: number; echoed: string }> {
  const key = crypto.randomBytes(16).toString('base64');
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: '127.0.0.1', port });
    let buffer = Buffer.alloc(0);
    let upgraded = false;

    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error('WebSocket echo timed out'));
    }, 5000);

    const extra = Object.entries(headers)
      .map(([k, v]) => `${k}: ${v}`)
      .join('\r\n');
    const handshake =
      `GET ${path} HTTP/1.1\r\n` +
      `Host: 127.0.0.1:${port}\r\n` +
      `Upgrade: websocket\r\n` +
      `Connection: Upgrade\r\n` +
      `Sec-WebSocket-Key: ${key}\r\n` +
      `Sec-WebSocket-Version: 13\r\n` +
      (extra ? `${extra}\r\n` : '') +
      `\r\n`;

    socket.on('connect', () => {
      socket.write(handshake);
    });

    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (!upgraded) {
        const sep = buffer.indexOf('\r\n\r\n');
        if (sep === -1) return;
        const head = buffer.subarray(0, sep).toString('utf8');
        const statusMatch = /^HTTP\/1\.1\s+(\d{3})/.exec(head);
        const statusCode = statusMatch ? Number.parseInt(statusMatch[1]!, 10) : 0;
        if (statusCode !== 101) {
          clearTimeout(timer);
          socket.destroy();
          resolve({ statusCode, echoed: '' });
          return;
        }
        upgraded = true;
        buffer = buffer.subarray(sep + 4);

        // Send masked client text frame (RFC 6455).
        const payload = Buffer.from(message, 'utf8');
        const mask = crypto.randomBytes(4);
        const masked = Buffer.alloc(payload.length);
        for (let i = 0; i < payload.length; i++) {
          masked[i] = payload[i]! ^ mask[i % 4]!;
        }
        const header = Buffer.from([0x81, 0x80 | payload.length]);
        socket.write(Buffer.concat([header, mask, masked]));
      }

      if (upgraded && buffer.length >= 2) {
        const len = buffer[1]! & 0x7f;
        if (buffer.length >= 2 + len) {
          const echoed = buffer.subarray(2, 2 + len).toString('utf8');
          clearTimeout(timer);
          socket.end();
          resolve({ statusCode: 101, echoed });
        }
      }
    });

    socket.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

export function getPort(server: http.Server): number {
  return (server.address() as AddressInfo).port;
}

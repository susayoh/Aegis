import crypto from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Duplex } from 'node:stream';

const WS_MAGIC = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function handleWebSocketFrame(socket: Duplex, buf: Buffer): Buffer {
  let offset = 0;
  while (buf.length - offset >= 2) {
    const opcode = buf[offset]! & 0x0f;
    const masked = (buf[offset + 1]! & 0x80) !== 0;
    let payloadLen = buf[offset + 1]! & 0x7f;
    let cursor = offset + 2;

    if (payloadLen === 126) {
      if (buf.length - cursor < 2) break;
      payloadLen = buf.readUInt16BE(cursor);
      cursor += 2;
    } else if (payloadLen === 127) {
      if (buf.length - cursor < 8) break;
      payloadLen = Number(buf.readBigUInt64BE(cursor));
      cursor += 8;
    }

    const maskLen = masked ? 4 : 0;
    if (buf.length - cursor < maskLen + payloadLen) break;

    const mask = masked ? buf.subarray(cursor, cursor + 4) : null;
    cursor += maskLen;
    const rawPayload = buf.subarray(cursor, cursor + payloadLen);
    const payload = Buffer.alloc(payloadLen);
    for (let i = 0; i < payloadLen; i++) {
      payload[i] = mask ? rawPayload[i]! ^ mask[i % 4]! : rawPayload[i]!;
    }
    offset = cursor + payloadLen;

    if (opcode === 0x08) {
      socket.end();
      return Buffer.alloc(0);
    }
    if (opcode === 0x01) {
      const responseText = Buffer.from(`echo:${payload.toString('utf8')}`, 'utf8');
      if (responseText.length < 126) {
        socket.write(Buffer.concat([Buffer.from([0x81, responseText.length]), responseText]));
      } else {
        const hdr = Buffer.alloc(4);
        hdr[0] = 0x81;
        hdr[1] = 126;
        hdr.writeUInt16BE(responseText.length, 2);
        socket.write(Buffer.concat([hdr, responseText]));
      }
    }
  }
  return buf.subarray(offset);
}

export interface UpstreamInstance {
  name: string;
  server: http.Server;
  url: string;
  port: number;
  receivedRequests: Array<{ method: string; url: string; headers: http.IncomingHttpHeaders }>;
  close: () => Promise<void>;
}

export async function startDummyUpstream(name: string, port = 0): Promise<UpstreamInstance> {
  const receivedRequests: Array<{ method: string; url: string; headers: http.IncomingHttpHeaders }> = [];
  const upgradedSockets = new Set<Duplex>();
  const server = http.createServer((req, res) => {
    const method = req.method ?? 'GET';
    const url = req.url ?? '/';
    receivedRequests.push({ method, url, headers: { ...req.headers } });

    // Intentional fingerprint headers so tests verify Aegis strips them.
    res.setHeader('Server', `DummyServer/9.9 (${name})`);
    res.setHeader('X-Powered-By', 'Express-Demo');
    res.setHeader('X-AspNet-Version', '4.0.30319');

    if (url.startsWith('/health')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, upstream: name }));
      return;
    }

    if (url.startsWith('/csp-custom')) {
      res.setHeader('Content-Security-Policy', "default-src 'self' https://cdn.example.com");
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ upstream: name, customCsp: true }));
      return;
    }

    if (url.startsWith('/slow')) {
      const parsed = new URL(url, 'http://127.0.0.1');
      const delay = Math.min(5000, Number(parsed.searchParams.get('ms')) || 300);
      setTimeout(() => {
        if (!res.writableEnded) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ upstream: name, delayedMs: delay }));
        }
      }, delay);
      return;
    }

    if (url.startsWith('/stream-download')) {
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Transfer-Encoding': 'chunked',
      });
      let i = 0;
      const sendNext = () => {
        if (i >= 5) {
          res.end();
          return;
        }
        res.write(`chunk-${i}-${name}\n`);
        i += 1;
        setTimeout(sendNext, 10);
      };
      sendNext();
      return;
    }

    if (url.startsWith('/stream-upload') || method === 'POST' || method === 'PUT' || method === 'PATCH') {
      const chunks: Buffer[] = [];
      let total = 0;
      req.on('data', (chunk: Buffer) => {
        total += chunk.length;
        // Keep only a preview for huge uploads so the dummy upstream stays lightweight too.
        if (total <= 1024 * 64) {
          chunks.push(chunk);
        }
      });
      req.on('end', () => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            upstream: name,
            method,
            url,
            receivedBytes: total,
            bodyPreview: Buffer.concat(chunks).toString('utf8').slice(0, 512),
            forwardedFor: req.headers['x-forwarded-for'] ?? null,
            requestId: req.headers['x-request-id'] ?? null,
            customHeader: req.headers['x-aegis-route'] ?? null,
          }),
        );
      });
      return;
    }

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        upstream: name,
        method,
        url,
        host: req.headers.host ?? null,
        forwardedFor: req.headers['x-forwarded-for'] ?? null,
        forwardedProto: req.headers['x-forwarded-proto'] ?? null,
        requestId: req.headers['x-request-id'] ?? null,
        extraHeader: req.headers['x-aegis-route'] ?? null,
      }),
    );
  });

  server.on('upgrade', (req, socket, head) => {
    const wsKey = req.headers['sec-websocket-key'];
    if (typeof wsKey !== 'string') {
      socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      socket.destroy();
      return;
    }
    upgradedSockets.add(socket);
    socket.once('close', () => upgradedSockets.delete(socket));
    const accept = crypto.createHash('sha1').update(`${wsKey}${WS_MAGIC}`).digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n` +
        'Server: DummyWS/1.0\r\n' +
        '\r\n',
    );
    let pending: Buffer = head.length > 0 ? Buffer.from(head) : Buffer.alloc(0);
    if (pending.length > 0) {
      pending = handleWebSocketFrame(socket, pending);
    }
    socket.on('data', (chunk: Buffer) => {
      pending = Buffer.concat([pending, chunk]);
      pending = handleWebSocketFrame(socket, pending);
    });
    socket.on('end', () => socket.end());
    socket.on('error', () => socket.destroy());
  });

  await new Promise<void>((resolve) => server.listen(port, '127.0.0.1', resolve));
  const addr = server.address() as AddressInfo;

  return {
    name,
    server,
    port: addr.port,
    url: `http://127.0.0.1:${addr.port}`,
    receivedRequests,
    close: () =>
      new Promise<void>((resolve) => {
        for (const ws of upgradedSockets) {
          ws.destroy();
        }
        upgradedSockets.clear();
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

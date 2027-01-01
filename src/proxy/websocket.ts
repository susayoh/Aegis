import http from 'node:http';
import https from 'node:https';
import type { Duplex } from 'node:stream';
import type { PoolEntry } from './upstream-pool.js';

export interface WebSocketProxyOptions {
  req: http.IncomingMessage;
  clientSocket: Duplex;
  head: Buffer;
  entry: PoolEntry;
  upstreamPath: string;
  clientIp: string;
  requestId: string;
  preserveHost: boolean;
  isHttpsClient: boolean;
  extraHeaders: Record<string, string>;
  timeoutMs: number;
  onEstablished: (clientSocket: Duplex, upstreamSocket: Duplex) => void;
  onClosed: (clientSocket: Duplex, upstreamSocket: Duplex | null, durationMs: number, error?: Error) => void;
}

export function writeRawHttpError(
  socket: Duplex,
  statusCode: number,
  reason: string,
  body: string,
  extraHeaders: Record<string, string> = {},
): void {
  if (socket.destroyed || !socket.writable) return;
  const payload = Buffer.from(body, 'utf8');
  const lines = [
    `HTTP/1.1 ${statusCode} ${reason}`,
    'Content-Type: application/json; charset=utf-8',
    `Content-Length: ${payload.length}`,
    'Connection: close',
    ...Object.entries(extraHeaders).map(([k, v]) => `${k}: ${v}`),
    '',
    '',
  ];
  socket.write(lines.join('\r\n'));
  socket.end(payload);
}

export function proxyWebSocketUpgrade(opts: WebSocketProxyOptions): void {
  const { req, clientSocket, head, entry } = opts;
  const startedAt = performance.now();
  let upstreamSocket: Duplex | null = null;
  let closed = false;

  const finalize = (error?: Error) => {
    if (closed) return;
    closed = true;
    const durationMs = Number((performance.now() - startedAt).toFixed(2));
    opts.onClosed(clientSocket, upstreamSocket, durationMs, error);
  };

  const forwardHeaders: http.OutgoingHttpHeaders = {};
  for (const [key, value] of Object.entries(req.headers)) {
    if (value === undefined) continue;
    forwardHeaders[key] = value;
  }

  // Ensure upgrade headers are preserved faithfully and set proxy forwarding metadata.
  forwardHeaders.connection = 'Upgrade';
  forwardHeaders.upgrade = req.headers.upgrade ?? 'websocket';
  if (!opts.preserveHost) {
    forwardHeaders.host = entry.url.host;
  }

  const prevXff = req.headers['x-forwarded-for'];
  const xffBase = Array.isArray(prevXff) ? prevXff.join(', ') : prevXff;
  forwardHeaders['x-forwarded-for'] = xffBase ? `${xffBase}, ${opts.clientIp}` : opts.clientIp;
  forwardHeaders['x-forwarded-proto'] = opts.isHttpsClient ? 'https' : 'http';
  if (req.headers.host) {
    forwardHeaders['x-forwarded-host'] = req.headers.host;
  }
  forwardHeaders['x-request-id'] = opts.requestId;

  for (const [k, v] of Object.entries(opts.extraHeaders)) {
    forwardHeaders[k.toLowerCase()] = v;
  }

  const port = entry.url.port
    ? Number(entry.url.port)
    : entry.isHttps
      ? 443
      : 80;
  const mod = entry.isHttps ? https : http;

  const upstreamReq = mod.request({
    hostname: entry.url.hostname,
    port,
    path: upstreamPathWithBase(entry.url.pathname, opts.upstreamPath),
    method: 'GET',
    headers: forwardHeaders,
    agent: false, // Dedicated socket required for upgraded tunnels.
    rejectUnauthorized: entry.config.rejectUnauthorized,
    timeout: opts.timeoutMs,
  });

  clientSocket.on('error', (err) => {
    upstreamReq.destroy(err);
    upstreamSocket?.destroy();
    finalize(err);
  });

  upstreamReq.on('timeout', () => {
    upstreamReq.destroy(new Error('WebSocket upstream upgrade timeout'));
  });

  upstreamReq.on('error', (err) => {
    writeRawHttpError(
      clientSocket,
      502,
      'Bad Gateway',
      JSON.stringify({ error: 'WebSocket upstream connection failed', requestId: opts.requestId }),
      { 'X-Request-Id': opts.requestId },
    );
    finalize(err);
  });

  upstreamReq.on('response', (upstreamRes) => {
    // Upstream rejected upgrade (e.g. 401/403/404); relay HTTP response cleanly.
    const status = upstreamRes.statusCode ?? 502;
    const statusText = upstreamRes.statusMessage || http.STATUS_CODES[status] || 'Error';
    const responseHeaders: string[] = [];
    for (let i = 0; i < upstreamRes.rawHeaders.length; i += 2) {
      const k = upstreamRes.rawHeaders[i];
      const v = upstreamRes.rawHeaders[i + 1];
      if (!k || v === undefined) continue;
      if (k.toLowerCase() === 'server' || k.toLowerCase() === 'x-powered-by') continue;
      responseHeaders.push(`${k}: ${v}`);
    }
    responseHeaders.push(`X-Request-Id: ${opts.requestId}`);
    if (!clientSocket.destroyed && clientSocket.writable) {
      clientSocket.write(`HTTP/1.1 ${status} ${statusText}\r\n${responseHeaders.join('\r\n')}\r\n\r\n`);
      upstreamRes.pipe(clientSocket);
    } else {
      upstreamRes.resume();
    }
    upstreamRes.on('end', () => finalize());
    upstreamRes.on('error', (err) => finalize(err));
  });

  upstreamReq.on('upgrade', (upstreamRes, socket, upstreamHead) => {
    upstreamSocket = socket;
    opts.onEstablished(clientSocket, socket);

    const statusLine = `HTTP/1.1 ${upstreamRes.statusCode ?? 101} ${upstreamRes.statusMessage || 'Switching Protocols'}`;
    const rawHeaderLines: string[] = [];
    for (let i = 0; i < upstreamRes.rawHeaders.length; i += 2) {
      const k = upstreamRes.rawHeaders[i];
      const v = upstreamRes.rawHeaders[i + 1];
      if (!k || v === undefined) continue;
      if (k.toLowerCase() === 'server' || k.toLowerCase() === 'x-powered-by') continue;
      rawHeaderLines.push(`${k}: ${v}`);
    }
    rawHeaderLines.push(`X-Request-Id: ${opts.requestId}`);

    if (clientSocket.destroyed || !clientSocket.writable) {
      socket.destroy();
      finalize();
      return;
    }

    clientSocket.write(`${statusLine}\r\n${rawHeaderLines.join('\r\n')}\r\n\r\n`);
    if (upstreamHead && upstreamHead.length > 0) {
      clientSocket.write(upstreamHead);
    }
    if (head && head.length > 0) {
      socket.write(head);
    }

    clientSocket.pipe(socket);
    socket.pipe(clientSocket);

    // Node http.Server accepts sockets with allowHalfOpen: true, so close the
    // return direction cleanly when either peer sends FIN.
    socket.on('end', () => {
      if (!clientSocket.writableEnded && !clientSocket.destroyed) clientSocket.end();
      if (!socket.writableEnded && !socket.destroyed) socket.end();
    });
    clientSocket.on('end', () => {
      if (!socket.writableEnded && !socket.destroyed) socket.end();
      if (!clientSocket.writableEnded && !clientSocket.destroyed) clientSocket.end();
    });

    socket.on('error', (err) => {
      clientSocket.destroy();
      finalize(err);
    });
    socket.on('close', () => {
      if (!clientSocket.destroyed) clientSocket.end();
      finalize();
    });
    clientSocket.on('close', () => {
      if (!socket.destroyed) socket.end();
      finalize();
    });
  });

  upstreamReq.end();
}

export function upstreamPathWithBase(basePathname: string, requestPathWithQuery: string): string {
  const base = basePathname === '/' ? '' : basePathname.replace(/\/+$/, '');
  if (!base) {
    return requestPathWithQuery.startsWith('/')
      ? requestPathWithQuery
      : `/${requestPathWithQuery}`;
  }
  const suffix = requestPathWithQuery.startsWith('/')
    ? requestPathWithQuery
    : `/${requestPathWithQuery}`;
  return `${base}${suffix}`;
}

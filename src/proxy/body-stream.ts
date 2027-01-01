import type http from 'node:http';
import { PassThrough, Readable } from 'node:stream';

export interface BodyPreparationOptions {
  shouldInspect: boolean;
  maxBodyBytes: number;
  maxInspectBodyBytes: number;
  onInspectOverflow: 'inspect_prefix' | 'block' | 'stream';
}

export type BodyPreparationResult =
  | {
      kind: 'ok';
      bodyText: string | null;
      truncatedForInspect: boolean;
      bytesRead: number;
      stream: Readable | null;
      hasBody: boolean;
      streamingPassthrough: boolean;
    }
  | {
      kind: 'rejected';
      statusCode: number;
      ruleId: string;
      message: string;
    };

export function requestHasBody(req: http.IncomingMessage): boolean {
  const method = (req.method ?? 'GET').toUpperCase();
  const hasTransferEncoding = req.headers['transfer-encoding'] !== undefined;
  const clRaw = req.headers['content-length'];
  const hasContentLength = clRaw !== undefined && clRaw !== '0';

  if (hasTransferEncoding || hasContentLength) {
    return true;
  }
  return method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE';
}

export function prepareRequestBody(
  req: http.IncomingMessage,
  options: BodyPreparationOptions,
): Promise<BodyPreparationResult> {
  const clRaw = req.headers['content-length'];
  const clStr = Array.isArray(clRaw) ? clRaw[0] : clRaw;
  const declaredLength =
    clStr !== undefined && /^\d+$/.test(clStr.trim()) ? Number.parseInt(clStr.trim(), 10) : null;

  if (declaredLength !== null && declaredLength > options.maxBodyBytes) {
    return Promise.resolve({
      kind: 'rejected',
      statusCode: 413,
      ruleId: 'limits.body_size',
      message: `Request body size (${declaredLength}) exceeds maximum allowed (${options.maxBodyBytes})`,
    });
  }

  if (!requestHasBody(req)) {
    return Promise.resolve({
      kind: 'ok',
      bodyText: null,
      truncatedForInspect: false,
      bytesRead: 0,
      stream: null,
      hasBody: false,
      streamingPassthrough: false,
    });
  }

  // Zero-buffering streaming passthrough when body inspection is disabled or skipped (e.g. binary upload).
  if (!options.shouldInspect) {
    let seen = 0;
    const limiter = new PassThrough();
    req.on('data', (chunk: Buffer) => {
      seen += chunk.length;
      if (seen > options.maxBodyBytes) {
        const err = new Error('Request body exceeds maxBodyBytes');
        req.destroy(err);
        limiter.destroy(err);
        return;
      }
      if (!limiter.write(chunk)) {
        req.pause();
        limiter.once('drain', () => req.resume());
      }
    });
    req.on('end', () => limiter.end());
    req.on('error', (err) => limiter.destroy(err));
    req.on('aborted', () => limiter.destroy(new Error('Client aborted request')));

    return Promise.resolve({
      kind: 'ok',
      bodyText: null,
      truncatedForInspect: false,
      bytesRead: declaredLength ?? 0,
      stream: limiter,
      hasBody: true,
      streamingPassthrough: true,
    });
  }

  // Fast-reject declared overflow when policy is strict 'block'.
  if (
    declaredLength !== null &&
    declaredLength > options.maxInspectBodyBytes &&
    options.onInspectOverflow === 'block'
  ) {
    return Promise.resolve({
      kind: 'rejected',
      statusCode: 413,
      ruleId: 'limits.inspect_body_size',
      message: `Request body size (${declaredLength}) exceeds inspection limit (${options.maxInspectBodyBytes})`,
    });
  }

  // Inspect up to maxInspectBodyBytes; if larger, replay captured prefix and stream the remainder live.
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let bufferedBytes = 0;
    let settled = false;

    const cleanupListeners = () => {
      req.removeListener('data', onData);
      req.removeListener('end', onEnd);
      req.removeListener('error', onError);
    };

    const onData = (chunk: Buffer) => {
      if (settled) return;

      if (bufferedBytes + chunk.length > options.maxBodyBytes) {
        settled = true;
        cleanupListeners();
        req.pause();
        resolve({
          kind: 'rejected',
          statusCode: 413,
          ruleId: 'limits.body_size',
          message: `Streamed request body exceeds maximum allowed (${options.maxBodyBytes})`,
        });
        return;
      }

      if (bufferedBytes + chunk.length <= options.maxInspectBodyBytes) {
        chunks.push(chunk);
        bufferedBytes += chunk.length;
        return;
      }

      // Overflowed inspection window!
      if (options.onInspectOverflow === 'block') {
        settled = true;
        cleanupListeners();
        req.pause();
        resolve({
          kind: 'rejected',
          statusCode: 413,
          ruleId: 'limits.inspect_body_size',
          message: `Streamed request body exceeds inspection limit (${options.maxInspectBodyBytes})`,
        });
        return;
      }

      // Slice just enough for the inspection window and seamlessly switch to streaming passthrough.
      const remainingInspect = options.maxInspectBodyBytes - bufferedBytes;
      if (remainingInspect > 0) {
        chunks.push(chunk.subarray(0, remainingInspect));
        bufferedBytes += remainingInspect;
      }
      const leftover = remainingInspect > 0 ? chunk.subarray(remainingInspect) : chunk;

      settled = true;
      cleanupListeners();
      req.pause();

      const bodyText =
        options.onInspectOverflow === 'inspect_prefix'
          ? Buffer.concat(chunks).toString('utf8')
          : null;

      const replay = new PassThrough();
      for (const c of chunks) {
        replay.write(c);
      }
      if (leftover.length > 0) {
        replay.write(leftover);
      }

      let totalBytes = bufferedBytes + leftover.length;
      req.on('data', (nextChunk: Buffer) => {
        totalBytes += nextChunk.length;
        if (totalBytes > options.maxBodyBytes) {
          const err = new Error('Streamed request body exceeds maxBodyBytes');
          req.destroy(err);
          replay.destroy(err);
          return;
        }
        if (!replay.write(nextChunk)) {
          req.pause();
          replay.once('drain', () => req.resume());
        }
      });
      req.on('end', () => replay.end());
      req.on('error', (err) => replay.destroy(err));
      req.on('aborted', () => replay.destroy(new Error('Client aborted request')));
      req.resume();

      resolve({
        kind: 'ok',
        bodyText,
        truncatedForInspect: true,
        bytesRead: declaredLength ?? totalBytes,
        stream: replay,
        hasBody: true,
        streamingPassthrough: true,
      });
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanupListeners();
      const buf = chunks.length > 0 ? Buffer.concat(chunks) : Buffer.alloc(0);
      resolve({
        kind: 'ok',
        bodyText: buf.length > 0 ? buf.toString('utf8') : null,
        truncatedForInspect: false,
        bytesRead: buf.length,
        stream: buf.length > 0 ? Readable.from([buf]) : null,
        hasBody: buf.length > 0,
        streamingPassthrough: false,
      });
    };

    const onError = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanupListeners();
      resolve({
        kind: 'rejected',
        statusCode: 400,
        ruleId: 'limits.body_read_error',
        message: `Failed reading request body: ${err.message}`,
      });
    };

    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
  });
}

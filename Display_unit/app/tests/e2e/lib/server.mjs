// Dual ephemeral server manager for K-ARGUS opaque-box E2E tests.
// Supports:
//  1) Real `app/scripts/serve.mjs` subprocess on PORT=0
//  2) In-process loopback mock-collector HTTP/SSE server on 127.0.0.1:0
//  3) `file://` URL resolution for `ONE_CLICK_PREVIEW.html`
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { readFile, stat } from 'node:fs/promises';
import { createServer } from 'node:http';
import { extname, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const APP_ROOT = resolve(fileURLToPath(new URL('../../../', import.meta.url)));
export const HANDOVER_ROOT = resolve(APP_ROOT, '..');
export const REPO_ROOT = resolve(HANDOVER_ROOT, '..');

export const CSP_POLICY = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "font-src 'self'",
  "base-uri 'none'",
  "object-src 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join('; ');

export const SECURITY_HEADERS = Object.freeze({
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': CSP_POLICY,
  'Cross-Origin-Resource-Policy': 'same-origin',
});

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

export function previewFileUrl() {
  const filePath = resolve(HANDOVER_ROOT, 'ONE_CLICK_PREVIEW.html');
  if (!existsSync(filePath)) {
    throw new Error(`Standalone preview not found at ${filePath}`);
  }
  return pathToFileURL(filePath).href;
}

export async function startRealServe({ env = {}, timeoutMs = 15000 } = {}) {
  const scriptPath = resolve(APP_ROOT, 'scripts/serve.mjs');
  const child = spawn(process.execPath, [scriptPath], {
    cwd: APP_ROOT,
    env: { ...process.env, PORT: '0', ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let stdout = '';
  let stderr = '';

  const url = await new Promise((resolvePromise, rejectPromise) => {
    const timer = setTimeout(() => {
      rejectPromise(new Error(`serve.mjs did not bind within ${timeoutMs}ms. stdout=${stdout} stderr=${stderr}`));
    }, timeoutMs);

    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString();
      const match = stdout.match(/http:\/\/127\.0\.0\.1:(\d+)/);
      if (match) {
        clearTimeout(timer);
        resolvePromise(match[0]);
      }
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString();
    });
    child.on('exit', (code) => {
      clearTimeout(timer);
      rejectPromise(new Error(`serve.mjs exited prematurely (${code}). stdout=${stdout} stderr=${stderr}`));
    });
  });

  const port = Number(new URL(url).port);
  let stopped = false;

  return {
    url,
    port,
    get stdout() {
      return stdout;
    },
    get stderr() {
      return stderr;
    },
    async stop() {
      if (stopped) return;
      stopped = true;
      if (child.exitCode !== null || child.killed) return;
      await new Promise((resolveStop) => {
        const forceTimer = setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {
            // Ignore.
          }
          resolveStop();
        }, 2000);
        child.once('exit', () => {
          clearTimeout(forceTimer);
          resolveStop();
        });
        try {
          child.kill('SIGTERM');
        } catch {
          clearTimeout(forceTimer);
          resolveStop();
        }
      });
    },
  };
}

export async function startMockCollector({
  inspectionHandler,
  displayHandler,
  staticAllowlist = 'serve',
  enforceSecurityHeaders = true,
  staticRoot = APP_ROOT,
} = {}) {
  let currentInspectionHandler = inspectionHandler || (() => ({
    version: 1,
    source: 'lima-systemd',
    guest: 'kargus-demo',
    checkedAt: new Date().toISOString(),
    status: 'unavailable',
    reason: 'guest-absent',
    lifecycle: 'unknown',
    services: [],
  }));
  let currentDisplayHandler = displayHandler || null;

  const requests = [];
  const sockets = new Set();
  const sseClients = new Set();

  const sendResponse = (req, res, statusCode, headers, body) => {
    res.writeHead(statusCode, headers);
    if (req.method === 'HEAD' || body === undefined) {
      res.end();
      return;
    }
    res.end(body);
  };

  const server = createServer(async (req, res) => {
    const baseHeaders = { ...SECURITY_HEADERS };
    try {
      const boundPort = server.address().port;
      const origin = `http://127.0.0.1:${boundPort}`;
      const urlObj = new URL(req.url || '/', origin);

      requests.push({
        method: req.method,
        url: req.url,
        pathname: urlObj.pathname,
        search: urlObj.search,
        headers: { ...req.headers },
        timestamp: Date.now(),
      });

      if (enforceSecurityHeaders) {
        if (req.headers.host !== `127.0.0.1:${boundPort}`) {
          sendResponse(req, res, 403, baseHeaders);
          return;
        }
        if (req.method !== 'GET' && req.method !== 'HEAD') {
          sendResponse(req, res, 405, { ...baseHeaders, Allow: 'GET, HEAD' });
          return;
        }
      }

      if (urlObj.pathname === '/api/v1/inspection' || urlObj.pathname.startsWith('/display/v1/')) {
        if (enforceSecurityHeaders) {
          const originHeader = req.headers.origin;
          const fetchSite = req.headers['sec-fetch-site'];
          if (
            (originHeader && originHeader !== origin) ||
            (fetchSite && !['same-origin', 'none'].includes(fetchSite))
          ) {
            sendResponse(req, res, 403, baseHeaders);
            return;
          }
        }
      }

      if (urlObj.pathname === '/api/v1/inspection') {
        const result = await currentInspectionHandler(req, res, {
          url: urlObj,
          origin,
          headers: baseHeaders,
        });
        if (res.writableEnded || res.headersSent) return;
        if (result && typeof result === 'object' && ('statusCode' in result || 'rawBody' in result || 'body' in result)) {
          const status = result.statusCode ?? 200;
          const hdrs = {
            ...baseHeaders,
            'Content-Type': MIME_TYPES['.json'],
            ...(result.headers || {}),
          };
          const payload =
            result.rawBody !== undefined
              ? result.rawBody
              : typeof result.body === 'string' || Buffer.isBuffer(result.body)
                ? result.body
                : JSON.stringify(result.body);
          sendResponse(req, res, status, hdrs, payload);
          return;
        }
        sendResponse(
          req,
          res,
          200,
          { ...baseHeaders, 'Content-Type': MIME_TYPES['.json'] },
          JSON.stringify(result),
        );
        return;
      }

      if (urlObj.pathname.startsWith('/display/v1/')) {
        if (!currentDisplayHandler) {
          sendResponse(
            req,
            res,
            404,
            { ...baseHeaders, 'Content-Type': MIME_TYPES['.json'] },
            JSON.stringify({ error: 'display-v1-not-implemented', path: urlObj.pathname }),
          );
          return;
        }
        const openSse = (extraHeaders = {}) => {
          res.writeHead(200, {
            ...baseHeaders,
            'Content-Type': 'text/event-stream; charset=utf-8',
            Connection: 'keep-alive',
            ...extraHeaders,
          });
          sseClients.add(res);
          res.on('close', () => sseClients.delete(res));
          return {
            sendEvent({ id, event, data, retry } = {}) {
              if (res.writableEnded) return;
              if (retry !== undefined) res.write(`retry: ${retry}\n`);
              if (id !== undefined) res.write(`id: ${id}\n`);
              if (event !== undefined) res.write(`event: ${event}\n`);
              const serialized = typeof data === 'string' ? data : JSON.stringify(data);
              for (const line of serialized.split('\n')) {
                res.write(`data: ${line}\n`);
              }
              res.write('\n');
            },
            close() {
              sseClients.delete(res);
              if (!res.writableEnded) res.end();
            },
          };
        };
        const result = await currentDisplayHandler(req, res, {
          url: urlObj,
          origin,
          headers: baseHeaders,
          openSse,
        });
        if (res.writableEnded || res.headersSent) return;
        if (result && typeof result === 'object' && ('statusCode' in result || 'rawBody' in result || 'body' in result)) {
          const status = result.statusCode ?? 200;
          const hdrs = {
            ...baseHeaders,
            'Content-Type': MIME_TYPES['.json'],
            ...(result.headers || {}),
          };
          const payload =
            result.rawBody !== undefined
              ? result.rawBody
              : typeof result.body === 'string' || Buffer.isBuffer(result.body)
                ? result.body
                : JSON.stringify(result.body);
          sendResponse(req, res, status, hdrs, payload);
          return;
        }
        if (result !== undefined) {
          sendResponse(
            req,
            res,
            200,
            { ...baseHeaders, 'Content-Type': MIME_TYPES['.json'] },
            JSON.stringify(result),
          );
          return;
        }
        sendResponse(req, res, 404, baseHeaders);
        return;
      }

      const relName = urlObj.pathname === '/' ? '/index.html' : urlObj.pathname;
      const allowed =
        staticAllowlist === 'serve'
          ? relName === '/index.html' || /^\/(?:src\/[a-z-]+\.js|styles\/[a-z-]+\.css)$/.test(relName)
          : relName === '/index.html' ||
            /^\/(?:src\/[a-zA-Z0-9._/-]+\.js|styles\/[a-zA-Z0-9._/-]+\.css|fixtures\/[a-zA-Z0-9._/-]+\.json)$/.test(
              relName,
            );
      if (!allowed) {
        sendResponse(req, res, 404, baseHeaders);
        return;
      }
      const targetFile = resolve(staticRoot, '.' + relName);
      if (!targetFile.startsWith(staticRoot + sep) && targetFile !== resolve(staticRoot, 'index.html')) {
        sendResponse(req, res, 403, baseHeaders);
        return;
      }
      const info = await stat(targetFile);
      if (!info.isFile()) {
        sendResponse(req, res, 404, baseHeaders);
        return;
      }
      const mimeType = MIME_TYPES[extname(targetFile)] || 'application/octet-stream';
      const content = req.method === 'GET' ? await readFile(targetFile) : undefined;
      sendResponse(req, res, 200, { ...baseHeaders, 'Content-Type': mimeType }, content);
    } catch {
      if (!res.headersSent) {
        sendResponse(req, res, 404, { ...baseHeaders, 'Content-Type': 'text/plain; charset=utf-8' });
      } else if (!res.writableEnded) {
        res.end();
      }
    }
  });

  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });

  await new Promise((resolveListen, rejectListen) => {
    server.once('error', rejectListen);
    server.listen(0, '127.0.0.1', resolveListen);
  });

  const port = server.address().port;
  const url = `http://127.0.0.1:${port}`;
  let stopped = false;

  return {
    url,
    port,
    requests,
    sseClients,
    setInspectionHandler(fn) {
      currentInspectionHandler = fn;
    },
    setDisplayHandler(fn) {
      currentDisplayHandler = fn;
    },
    clearRequests() {
      requests.length = 0;
    },
    async stop() {
      if (stopped) return;
      stopped = true;
      for (const client of [...sseClients]) {
        try {
          client.end();
        } catch {
          // Ignore.
        }
      }
      for (const socket of [...sockets]) {
        try {
          socket.destroy();
        } catch {
          // Ignore.
        }
      }
      await new Promise((resolveClose) => server.close(() => resolveClose()));
    },
  };
}

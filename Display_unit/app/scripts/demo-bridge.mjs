import { spawn } from 'node:child_process';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const FORBIDDEN_FIELDS = [
  'raw_manifest_sha256',
  'boot_sha256',
  'target_anchor_sha256',
  'workload_ack_sha256',
  'signing_key',
  'bearer_token',
  'session_nonce',
];
export const REDACTED_SENTINEL = '[redacted]';

const DEFAULT_REPO_ROOT = resolve(fileURLToPath(new URL('../../../', import.meta.url)));
const DEFAULT_BACKEND_SCRIPT = resolve(DEFAULT_REPO_ROOT, 'Display_unit/backend/app.py');
const COMMAND_BODY_LIMIT = 65536;
const UPLOAD_BODY_LIMIT = 14 * 1024 * 1024;
const JSON_PROXY_LIMIT = 16 * 1024 * 1024;
const STARTUP_TIMEOUT_MS = 15000;
const REQUEST_TIMEOUT_MS = 15000;
const RUN_ID_RE = /^[A-Za-z0-9._-]+$/;

export function redactFields(obj, role = 'viewer') {
  if (!obj || typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) return obj.map(item => redactFields(item, role));
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (FORBIDDEN_FIELDS.includes(k)) {
      out[k] = REDACTED_SENTINEL;
    } else {
      out[k] = redactFields(v, role);
    }
  }
  return out;
}

function safeTokenEqual(presented, expected) {
  if (typeof presented !== 'string' || typeof expected !== 'string' || !presented || !expected) {
    return false;
  }
  const a = Buffer.from(presented, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function sendJson(res, method, status, data, securityHeaders, extraHeaders = {}) {
  if (res.writableEnded) return;
  const body = JSON.stringify(redactFields(data));
  res.writeHead(status, {
    ...securityHeaders,
    'Content-Type': 'application/json; charset=utf-8',
    ...extraHeaders,
  });
  res.end(method === 'HEAD' ? undefined : body);
}

function readJsonBody(req, limitBytes) {
  return new Promise((resolveBody, rejectBody) => {
    const contentLengthRaw = req.headers['content-length'];
    if (contentLengthRaw !== undefined) {
      const len = Number(contentLengthRaw);
      if (!Number.isInteger(len) || len < 0 || len > limitBytes) {
        rejectBody(Object.assign(new Error('INVALID_BODY_SIZE_OR_TYPE'), { status: 413 }));
        return;
      }
    }
    const contentType = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
    if (contentType !== 'application/json') {
      rejectBody(Object.assign(new Error('INVALID_BODY_SIZE_OR_TYPE'), { status: 413 }));
      return;
    }
    const chunks = [];
    let total = 0;
    let settled = false;
    const fail = (err) => {
      if (settled) return;
      settled = true;
      rejectBody(err);
    };
    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > limitBytes) {
        req.destroy();
        fail(Object.assign(new Error('INVALID_BODY_SIZE_OR_TYPE'), { status: 413 }));
        return;
      }
      chunks.push(chunk);
    });
    req.on('aborted', () => fail(Object.assign(new Error('Request aborted'), { status: 400 })));
    req.on('error', (err) => fail(Object.assign(new Error(err.message || 'Read error'), { status: 400 })));
    req.on('end', () => {
      if (settled) return;
      settled = true;
      const raw = Buffer.concat(chunks);
      let parsed;
      try {
        parsed = JSON.parse(raw.toString('utf8'));
      } catch {
        rejectBody(Object.assign(new Error('Invalid JSON body'), { status: 400 }));
        return;
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        rejectBody(Object.assign(new Error('JSON object required'), { status: 400 }));
        return;
      }
      resolveBody(Buffer.from(JSON.stringify(parsed), 'utf8'));
    });
  });
}

function backendRequest({ port, path, method = 'GET', headers = {}, body = null, timeoutMs = REQUEST_TIMEOUT_MS }) {
  return new Promise((resolveReq, rejectReq) => {
    const req = httpRequest(
      {
        agent: false,
        host: '127.0.0.1',
        port,
        path,
        method,
        headers: {
          Host: `127.0.0.1:${port}`,
          Connection: 'close',
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        let total = 0;
        res.on('data', (chunk) => {
          total += chunk.length;
          if (total > JSON_PROXY_LIMIT) {
            res.destroy();
            rejectReq(Object.assign(new Error('Backend response exceeded limit'), { status: 502 }));
            return;
          }
          chunks.push(chunk);
        });
        res.on('error', (err) => rejectReq(Object.assign(err, { status: 502 })));
        res.on('end', () => {
          resolveReq({
            status: res.statusCode || 502,
            headers: res.headers,
            body: Buffer.concat(chunks),
          });
        });
      },
    );
    if (timeoutMs > 0) {
      req.setTimeout(timeoutMs, () => {
        req.destroy(Object.assign(new Error('Backend request timed out'), { status: 504 }));
      });
    }
    req.on('error', (err) => rejectReq(Object.assign(err, { status: err.status || 503 })));
    if (body) req.write(body);
    req.end();
  });
}

function redactSseLine(line) {
  if (!line.startsWith('data:')) return line;
  const rawPayload = line.slice(5).trimStart();
  if (!rawPayload) return line;
  try {
    const parsed = JSON.parse(rawPayload);
    return `data: ${JSON.stringify(redactFields(parsed))}`;
  } catch {
    return line;
  }
}

export function createDemoBridge(options = {}) {
  const repoRoot = options.repoRoot || DEFAULT_REPO_ROOT;
  const backendScript = options.backendScript || DEFAULT_BACKEND_SCRIPT;
  const pythonBin = options.pythonBin || process.env.KARGUS_DEMO_PYTHON || 'python3';
  const configuredPort = options.port !== undefined
    ? Number(options.port)
    : (process.env.KARGUS_DEMO_PORT !== undefined && process.env.KARGUS_DEMO_PORT !== ''
      ? Number(process.env.KARGUS_DEMO_PORT)
      : 0);
  const enabled = options.enabled !== undefined
    ? Boolean(options.enabled)
    : process.env.KARGUS_DEMO_BRIDGE !== '0';
  const eager = options.eager !== undefined
    ? Boolean(options.eager)
    : process.env.KARGUS_DEMO_SIDECAR === '1';

  const browserSession = randomBytes(24).toString('base64url');

  let child = null;
  let backendPort = null;
  let backendSession = null;
  let startPromise = null;
  let bootstrapPromise = null;
  let closing = false;
  const activeStreams = new Set();

  function clearBackendState() {
    backendPort = null;
    backendSession = null;
    bootstrapPromise = null;
    child = null;
    for (const cleanup of [...activeStreams]) {
      try { cleanup(); } catch {}
    }
    activeStreams.clear();
  }

  async function fetchBackendBootstrap(port) {
    if (bootstrapPromise) return bootstrapPromise;
    bootstrapPromise = (async () => {
      const resp = await backendRequest({ port, path: '/api/v1/bootstrap', method: 'GET' });
      if (resp.status !== 200) {
        throw Object.assign(new Error(`Backend bootstrap returned HTTP ${resp.status}`), { status: 503 });
      }
      let parsed;
      try {
        parsed = JSON.parse(resp.body.toString('utf8'));
      } catch {
        throw Object.assign(new Error('Backend bootstrap returned invalid JSON'), { status: 502 });
      }
      if (!parsed || typeof parsed !== 'object' || typeof parsed.session !== 'string' || !parsed.session) {
        throw Object.assign(new Error('Backend bootstrap missing session token'), { status: 502 });
      }
      backendSession = parsed.session;
      return parsed;
    })().finally(() => {
      bootstrapPromise = null;
    });
    return bootstrapPromise;
  }

  async function startBackend() {
    if (!enabled) {
      throw Object.assign(new Error('Live demo bridge disabled via KARGUS_DEMO_BRIDGE=0'), {
        status: 503,
        code: 'DEMO_BRIDGE_DISABLED',
      });
    }
    if (closing) {
      throw Object.assign(new Error('Server is shutting down'), { status: 503, code: 'DEMO_BRIDGE_CLOSING' });
    }
    if (!Number.isInteger(configuredPort) || configuredPort < 0 || configuredPort > 65535) {
      throw Object.assign(new Error('Invalid KARGUS_DEMO_PORT'), { status: 500, code: 'DEMO_BRIDGE_CONFIG' });
    }
    if (!existsSync(backendScript)) {
      throw Object.assign(new Error('Live demo backend script is not present'), {
        status: 503,
        code: 'DEMO_BACKEND_UNAVAILABLE',
      });
    }

    const args = [backendScript, 'serve', '--controller-only', '--no-browser', '--no-vm', '--port', String(configuredPort)];
    const proc = spawn(pythonBin, args, {
      cwd: repoRoot,
      env: { ...process.env, PYTHONUNBUFFERED: '1' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    child = proc;

    let stdoutTail = '';
    let stderrTail = '';
    const appendTail = (prev, chunk) => {
      const next = prev + chunk.toString('utf8');
      return next.length > 8192 ? next.slice(-8192) : next;
    };

    const boundPort = await new Promise((resolvePort, rejectPort) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        try { proc.kill('SIGKILL'); } catch {}
        rejectPort(Object.assign(
          new Error(`Live demo backend did not bind within ${STARTUP_TIMEOUT_MS}ms`),
          { status: 503, code: 'DEMO_BACKEND_TIMEOUT' },
        ));
      }, STARTUP_TIMEOUT_MS);

      const onOutput = (isErr) => (chunk) => {
        if (isErr) stderrTail = appendTail(stderrTail, chunk);
        else stdoutTail = appendTail(stdoutTail, chunk);
        if (settled) return;
        const match = (stdoutTail + '\n' + stderrTail).match(/http:\/\/127\.0\.0\.1:(\d+)/);
        if (match) {
          settled = true;
          clearTimeout(timer);
          resolvePort(Number(match[1]));
        }
      };

      proc.stdout.on('data', onOutput(false));
      proc.stderr.on('data', onOutput(true));
      proc.once('error', (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        rejectPort(Object.assign(new Error(`Failed to spawn live demo backend: ${err.message}`), {
          status: 503,
          code: 'DEMO_BACKEND_SPAWN_ERROR',
        }));
      });
      proc.once('exit', (code, signal) => {
        if (child === proc) clearBackendState();
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        const detail = stderrTail.trim().split(/\r?\n/).slice(-3).join(' ');
        rejectPort(Object.assign(
          new Error(`Live demo backend exited prematurely (${code ?? signal})${detail ? ': ' + detail : ''}`),
          { status: 503, code: 'DEMO_BACKEND_EXITED' },
        ));
      });
    });

    proc.once('exit', () => {
      if (child === proc) clearBackendState();
    });

    backendPort = boundPort;
    await fetchBackendBootstrap(boundPort);
    return { port: backendPort, session: backendSession };
  }

  async function ensureStarted() {
    if (!enabled) {
      throw Object.assign(new Error('Live demo bridge disabled via KARGUS_DEMO_BRIDGE=0'), {
        status: 503,
        code: 'DEMO_BRIDGE_DISABLED',
      });
    }
    if (child && child.exitCode === null && !child.killed && backendPort && backendSession) {
      return { port: backendPort, session: backendSession };
    }
    if (!startPromise) {
      startPromise = startBackend().finally(() => {
        startPromise = null;
      });
    }
    return startPromise;
  }

  if (eager && enabled && existsSync(backendScript)) {
    ensureStarted().catch(() => {});
  }

  async function handleState(req, res, securityHeaders) {
    const { port } = await ensureStarted();
    const bootstrap = await fetchBackendBootstrap(port);
    const { session: _backendSecret, ...rest } = bootstrap;
    const payload = redactFields(rest);
    payload.session = browserSession;
    sendJson(res, req.method, 200, payload, securityHeaders);
  }

  async function handleEvents(req, res, urlObj, securityHeaders) {
    const { port } = await ensureStarted();
    if (req.method === 'HEAD') {
      res.writeHead(200, {
        ...securityHeaders,
        'Content-Type': 'text/event-stream; charset=utf-8',
        Connection: 'keep-alive',
      });
      res.end();
      return;
    }

    const upstreamHeaders = { Host: `127.0.0.1:${port}`, Connection: 'close' };
    const lastEventId = req.headers['last-event-id'];
    if (typeof lastEventId === 'string' && lastEventId.length > 0 && lastEventId.length <= 256) {
      upstreamHeaders['Last-Event-ID'] = lastEventId;
    }

    const upstreamReq = httpRequest(
      {
        agent: false,
        host: '127.0.0.1',
        port,
        path: `/api/v1/events${urlObj.search || ''}`,
        method: 'GET',
        headers: upstreamHeaders,
      },
      (upstreamRes) => {
        res.socket?.setTimeout(0);
        res.writeHead(upstreamRes.statusCode || 200, {
          ...securityHeaders,
          'Content-Type': upstreamRes.headers['content-type'] || 'text/event-stream; charset=utf-8',
          Connection: 'keep-alive',
          'X-Accel-Buffering': 'no',
        });

        let carry = '';
        upstreamRes.on('data', (chunk) => {
          if (res.writableEnded) return;
          const text = carry + chunk.toString('utf8');
          const lines = text.split('\n');
          carry = lines.pop() ?? '';
          if (lines.length > 0) {
            const out = lines.map(redactSseLine).join('\n') + '\n';
            res.write(out);
          }
        });
        upstreamRes.on('end', () => {
          if (!res.writableEnded) {
            if (carry) res.write(redactSseLine(carry));
            res.end();
          }
          cleanup();
        });
        upstreamRes.on('error', () => {
          if (!res.writableEnded) res.end();
          cleanup();
        });
      },
    );
    upstreamReq.setTimeout(0);

    const cleanup = () => {
      activeStreams.delete(cleanup);
      try { upstreamReq.destroy(); } catch {}
      if (!res.writableEnded) {
        try { res.end(); } catch {}
      }
    };
    activeStreams.add(cleanup);

    upstreamReq.on('error', () => {
      if (!res.headersSent) {
        sendJson(res, req.method, 503, { error: 'DEMO_EVENTS_UNAVAILABLE' }, securityHeaders);
      } else if (!res.writableEnded) {
        res.end();
      }
      cleanup();
    });
    req.on('close', cleanup);
    res.on('close', cleanup);
    upstreamReq.end();
  }

  async function handleRun(req, res, runIdRaw, isExport, securityHeaders) {
    let runId;
    try {
      runId = decodeURIComponent(runIdRaw);
    } catch {
      sendJson(res, req.method, 404, { error: 'RUN_NOT_FOUND' }, securityHeaders);
      return;
    }
    if (!runId || runId.length > 128 || !RUN_ID_RE.test(runId) || runId.includes('..')) {
      sendJson(res, req.method, 404, { error: 'RUN_NOT_FOUND' }, securityHeaders);
      return;
    }
    const { port } = await ensureStarted();
    const targetPath = isExport
      ? `/api/v1/runs/${encodeURIComponent(runId)}/export`
      : `/api/v1/runs/${encodeURIComponent(runId)}`;

    const upstreamReq = httpRequest(
      {
        agent: false,
        host: '127.0.0.1',
        port,
        path: targetPath,
        method: 'GET',
        headers: { Host: `127.0.0.1:${port}`, Connection: 'close' },
      },
      (upstreamRes) => {
        const contentType = String(upstreamRes.headers['content-type'] || '').toLowerCase();
        const extra = {};
        if (typeof upstreamRes.headers['content-disposition'] === 'string') {
          extra['Content-Disposition'] = upstreamRes.headers['content-disposition'];
        }

        if (contentType.includes('application/zip') || contentType.includes('application/octet-stream')) {
          if (upstreamRes.headers['content-length'] !== undefined) {
            extra['Content-Length'] = upstreamRes.headers['content-length'];
          }
          res.writeHead(upstreamRes.statusCode || 200, {
            ...securityHeaders,
            'Content-Type': upstreamRes.headers['content-type'],
            ...extra,
          });
          if (req.method === 'HEAD') {
            upstreamRes.resume();
            res.end();
            return;
          }
          upstreamRes.pipe(res);
          upstreamRes.on('error', () => {
            if (!res.writableEnded) res.end();
          });
          return;
        }

        const chunks = [];
        let total = 0;
        upstreamRes.on('data', (chunk) => {
          total += chunk.length;
          if (total > JSON_PROXY_LIMIT) {
            upstreamRes.destroy();
            if (!res.headersSent) {
              sendJson(res, req.method, 502, { error: 'RUN_RESPONSE_TOO_LARGE' }, securityHeaders);
            }
            return;
          }
          chunks.push(chunk);
        });
        upstreamRes.on('error', () => {
          if (!res.headersSent) {
            sendJson(res, req.method, 502, { error: 'RUN_PROXY_ERROR' }, securityHeaders);
          }
        });
        upstreamRes.on('end', () => {
          if (res.writableEnded || res.headersSent) return;
          const raw = Buffer.concat(chunks).toString('utf8');
          try {
            const parsed = JSON.parse(raw);
            sendJson(res, req.method, upstreamRes.statusCode || 200, parsed, securityHeaders, extra);
          } catch {
            res.writeHead(upstreamRes.statusCode || 502, {
              ...securityHeaders,
              'Content-Type': upstreamRes.headers['content-type'] || 'text/plain; charset=utf-8',
              ...extra,
            });
            res.end(req.method === 'HEAD' ? undefined : raw);
          }
        });
      },
    );
    upstreamReq.setTimeout(REQUEST_TIMEOUT_MS, () => {
      upstreamReq.destroy(Object.assign(new Error('Run export timed out'), { status: 504 }));
    });
    upstreamReq.on('error', (err) => {
      if (!res.headersSent) {
        sendJson(res, req.method, err.status || 503, { error: err.message || 'DEMO_BACKEND_UNAVAILABLE' }, securityHeaders);
      }
    });
    res.on('close', () => {
      if (!res.writableEnded) {
        try { upstreamReq.destroy(); } catch {}
      }
    });
    upstreamReq.end();
  }

  async function handlePost(req, res, targetPath, limitBytes, securityHeaders) {
    if (!safeTokenEqual(req.headers['x-kargus-session'], browserSession)) {
      sendJson(res, req.method, 403, { error: 'SAME_ORIGIN_SESSION_REQUIRED' }, securityHeaders);
      return;
    }
    let bodyBuf;
    try {
      bodyBuf = await readJsonBody(req, limitBytes);
    } catch (err) {
      sendJson(res, req.method, err.status || 400, { error: err.message || 'BAD_REQUEST' }, securityHeaders);
      return;
    }

    let { port, session } = await ensureStarted();
    let resp = await backendRequest({
      port,
      path: targetPath,
      method: 'POST',
      headers: {
        Origin: `http://127.0.0.1:${port}`,
        'X-Kargus-Session': session,
        'Content-Type': 'application/json',
        'Content-Length': String(bodyBuf.length),
      },
      body: bodyBuf,
    });

    if (resp.status === 403) {
      await fetchBackendBootstrap(port);
      resp = await backendRequest({
        port,
        path: targetPath,
        method: 'POST',
        headers: {
          Origin: `http://127.0.0.1:${port}`,
          'X-Kargus-Session': backendSession,
          'Content-Type': 'application/json',
          'Content-Length': String(bodyBuf.length),
        },
        body: bodyBuf,
      });
    }

    try {
      const parsed = JSON.parse(resp.body.toString('utf8'));
      sendJson(res, req.method, resp.status, parsed, securityHeaders);
    } catch {
      res.writeHead(resp.status, {
        ...securityHeaders,
        'Content-Type': resp.headers['content-type'] || 'application/json; charset=utf-8',
      });
      res.end(resp.body);
    }
  }

  async function handleRequest(req, res, urlObj, securityHeaders) {
    const pathname = urlObj.pathname;
    try {
      if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/api/v1/demo/state') {
        await handleState(req, res, securityHeaders);
        return;
      }
      if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/api/v1/demo/events') {
        await handleEvents(req, res, urlObj, securityHeaders);
        return;
      }
      if (req.method === 'GET' || req.method === 'HEAD') {
        const runMatch = pathname.match(/^\/api\/v1\/demo\/runs\/([^/]+)(\/export)?$/);
        if (runMatch) {
          await handleRun(req, res, runMatch[1], Boolean(runMatch[2]), securityHeaders);
          return;
        }
      }
      if (req.method === 'POST' && pathname === '/api/v1/demo/commands') {
        await handlePost(req, res, '/api/v1/commands', COMMAND_BODY_LIMIT, securityHeaders);
        return;
      }
      if (req.method === 'POST' && pathname === '/api/v1/demo/uploads') {
        await handlePost(req, res, '/api/v1/uploads', UPLOAD_BODY_LIMIT, securityHeaders);
        return;
      }
      sendJson(res, req.method, 404, { error: 'UNKNOWN_API' }, securityHeaders);
    } catch (err) {
      if (!res.headersSent) {
        sendJson(
          res,
          req.method,
          err?.status || 503,
          { error: err?.code || 'DEMO_BACKEND_UNAVAILABLE', message: err?.message || 'Demo backend unavailable' },
          securityHeaders,
        );
      } else if (!res.writableEnded) {
        res.end();
      }
    }
  }

  async function stop() {
    closing = true;
    const proc = child;
    for (const cleanup of [...activeStreams]) {
      try { cleanup(); } catch {}
    }
    activeStreams.clear();
    if (!proc || proc.exitCode !== null || proc.killed) {
      clearBackendState();
      return;
    }
    await new Promise((resolveStop) => {
      const timer = setTimeout(() => {
        try { proc.kill('SIGKILL'); } catch {}
        resolveStop();
      }, 3000);
      timer.unref?.();
      proc.once('exit', () => {
        clearTimeout(timer);
        resolveStop();
      });
      try {
        proc.kill('SIGTERM');
      } catch {
        clearTimeout(timer);
        resolveStop();
      }
    });
    clearBackendState();
  }

  return {
    handleRequest,
    stop,
    get browserSession() { return browserSession; },
    get backendPort() { return backendPort; },
    get isRunning() { return Boolean(child && child.exitCode === null && !child.killed); },
  };
}

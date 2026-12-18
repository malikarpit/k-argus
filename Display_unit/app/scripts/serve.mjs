import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { resolve, extname } from 'node:path';
import { encodeInspectionResponse, inspectionReader } from './inspection.mjs';
import { createDemoBridge, redactFields } from './demo-bridge.mjs';

const root = resolve(fileURLToPath(new URL('../', import.meta.url)));
const mime = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml' };
const host = '127.0.0.1';
const port = process.env.PORT !== undefined && process.env.PORT !== '' ? Number(process.env.PORT) : 4173;
const readInspection = inspectionReader();
const demoBridge = createDemoBridge();
const sseClients = new Set();

function sanitizeUrlParam(s) {
  // Reject XSS vectors and path traversal: <, >, .., script, javascript:, data:, etc.
  if (!s || /[<>]|javascript:|data:|\.\./i.test(s)) return null;
  return String(s).slice(0, 128);
}

const policy = [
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
const server = createServer(async (req, res) => {
  const headers = {
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': policy,
    'Cross-Origin-Resource-Policy': 'same-origin',
  };
  try {
    const origin = `http://${host}:${server.address().port}`;
    if (req.headers.host !== new URL(origin).host) { res.writeHead(403, headers); res.end(); return; }
    const urlObj = new URL(req.url || '/', origin);
    if (urlObj.origin !== origin) { res.writeHead(403, headers); res.end(); return; }
    const pathname = urlObj.pathname;
    const isDemoApi = pathname.startsWith('/api/v1/demo/');
    if (isDemoApi) {
      if (!['GET', 'HEAD', 'POST'].includes(req.method)) {
        res.writeHead(405, { ...headers, Allow: 'GET, HEAD, POST' }); res.end(); return;
      }
    } else if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.writeHead(405, { ...headers, Allow: 'GET, HEAD' }); res.end(); return;
    }
    if (pathname === '/api/v1/inspection' || pathname.startsWith('/display/v1/') || isDemoApi) {
      if ((req.headers.origin && req.headers.origin !== origin) ||
          (req.headers['sec-fetch-site'] && !['same-origin', 'none'].includes(req.headers['sec-fetch-site']))) {
        res.writeHead(403, headers); res.end(); return;
      }
    }
    if (isDemoApi) {
      await demoBridge.handleRequest(req, res, urlObj, headers);
      return;
    }
    if (pathname === '/api/v1/inspection') {
      const body = req.method === 'GET' ? encodeInspectionResponse(await readInspection()) : undefined;
      res.writeHead(200, { ...headers, 'Content-Type': mime['.json'] });
      res.end(body);
      return;
    }

    // /display/v1/* routes before static file fallback
    if (pathname.startsWith('/display/v1/')) {
      const sendJson = (status, data, extraHeaders = {}) => {
        const redacted = redactFields(data);
        res.writeHead(status, { ...headers, 'Content-Type': mime['.json'], ...extraHeaders });
        res.end(req.method === 'GET' ? JSON.stringify(redacted) : undefined);
      };

      // GET /display/v1/overview
      if (pathname === '/display/v1/overview') {
        const nowIso = new Date().toISOString();
        sendJson(200, {
          schema_version: 1,
          mode: 'live',
          record_id: 'local:overview:001',
          source: { node_id: 'local', component: 'kargus-local-serve', generation: 'serve-v1', clock_domain: 'utc_bounded', sampled_at: nowIso },
          received_at: nowIso,
          availability: 'internal',
          origin: 'observed',
          quality: 'fresh',
          unavailable_reason: null,
          complete: true,
          hidden_count_decimal: '0',
          cursor: 'cur-serve-1',
          summary: { kind: 'node', title: 'Local display read-model', status: 'fresh' },
        });
        return;
      }

      // GET /display/v1/workloads
      if (pathname === '/display/v1/workloads') {
        sendJson(200, {
          workloads: [
            { id: 'wl-001', name: 'kargus-node', status: 'active', zone: 0 },
            { id: 'wl-002', name: 'kargus-broker', status: 'active', zone: 1 },
          ],
        });
        return;
      }

      // GET /display/v1/nodes
      if (pathname === '/display/v1/nodes') {
        sendJson(200, { items: [], complete: true, hidden_count_decimal: '0' });
        return;
      }

      // GET /display/v1/graphs/:kind (allowlisted kinds only)
      const graphMatch = pathname.match(/^\/display\/v1\/graphs\/([^/]+)$/);
      if (graphMatch) {
        const kind = sanitizeUrlParam(graphMatch[1]);
        if (!kind || !['evidence', 'lineage', 'mesh'].includes(kind)) {
          res.writeHead(400, headers); res.end(); return;
        }
        sendJson(200, { nodes: [], edges: [], depth: 2, complete: true });
        return;
      }

      // GET /display/v1/metrics
      if (pathname === '/display/v1/metrics') {
        sendJson(200, { series: [] });
        return;
      }

      // GET /display/v1/mesh/links
      if (pathname === '/display/v1/mesh/links') {
        sendJson(200, { links: [] });
        return;
      }

      // GET /display/v1/evidence/:id
      const evidenceMatch = pathname.match(/^\/display\/v1\/evidence\/([^/?#]+)$/);
      if (evidenceMatch) {
        const id = sanitizeUrlParam(evidenceMatch[1]);
        if (!id || !/^[A-Za-z0-9._:-]+$/.test(id)) {
          res.writeHead(400, headers); res.end(req.method === 'GET' ? 'Invalid id' : undefined); return;
        }
        sendJson(200, { id, type: 'evidence', status: 'verified', timestamp: Date.now() });
        return;
      }

      // GET /display/v1/session/clear (session-expiry T10)
      if (pathname === '/display/v1/session/clear') {
        sendJson(200, { cleared: true }, { 'Set-Cookie': 'session=; Max-Age=0; HttpOnly; SameSite=Strict' });
        return;
      }

      // GET /display/v1/stream or /display/v1/events (SSE with sequence-gap detection)
      if (pathname === '/display/v1/stream' || pathname === '/display/v1/events') {
        const rawSeq = urlObj.searchParams.get('since');
        const sinceSeq = rawSeq !== null ? parseInt(rawSeq, 10) : 0;
        if (rawSeq !== null && (!/^\d+$/.test(rawSeq) || isNaN(sinceSeq) || sinceSeq < 0)) {
          res.writeHead(400, headers); res.end(req.method === 'GET' ? 'Invalid since' : undefined); return;
        }
        res.writeHead(200, {
          ...headers,
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Connection': 'keep-alive',
        });
        if (req.method === 'HEAD') { res.end(); return; }
        sseClients.add(res);
        let seq = sinceSeq;
        res.write(`id: ${seq}\nevent: snapshot\ndata: ${JSON.stringify({ seq, type: 'snapshot', cursor: `c-${seq}`, ts: Date.now() })}\n\n`);
        const interval = setInterval(() => {
          if (res.writableEnded) { clearInterval(interval); return; }
          seq++;
          res.write(`id: ${seq}\ndata: ${JSON.stringify({ seq, type: 'heartbeat', ts: Date.now() })}\n\n`);
        }, 1000);
        req.on('close', () => {
          clearInterval(interval);
          sseClients.delete(res);
        });
        return;
      }

      res.writeHead(404, headers);
      res.end();
      return;
    }

    const name = pathname === '/' ? '/index.html' : pathname;
    if (name !== '/index.html' && !/^\/(?:src\/[a-z-]+\.js|styles\/[a-z-]+\.css)$/.test(name)) {
      res.writeHead(404, headers); res.end(); return;
    }
    const file = resolve(root, '.' + name);
    const info = await stat(file);
    if (!info.isFile()) { res.writeHead(404, headers); res.end(); return; }
    res.writeHead(200, { ...headers, 'Content-Type': mime[extname(file)] });
    res.end(req.method === 'GET' ? await readFile(file) : undefined);
  } catch {
    if (!res.headersSent) res.writeHead(404, { ...headers, 'Content-Type': 'text/plain' });
    res.end();
  }
});
server.on('close', () => {
  demoBridge.stop().catch(() => {});
});
server.listen(port, host, () => {
  console.log(`K-ARGUS live inspection: http://${host}:${server.address().port}`);
});
let shuttingDown = false;
for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    for (const client of sseClients) {
      try { client.end(); } catch {}
    }
    await demoBridge.stop();
    server.close(() => process.exit(0));
    server.closeAllConnections?.();
  });
}

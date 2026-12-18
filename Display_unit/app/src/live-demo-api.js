/**
 * In-memory client for the K-ARGUS Live Demo bridge (/api/v1/demo/*).
 * Never persists session tokens or API payloads to Web Storage.
 */

let sessionToken = null;

export function canUseLiveDemoApi() {
  return typeof location !== 'undefined' && (location.protocol === 'http:' || location.protocol === 'https:');
}

export function clearLiveDemoSession() {
  sessionToken = null;
}

export function generateDemoRequestId() {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  const part = () => Math.floor(Math.random() * 0xffffffff).toString(16).padStart(8, '0');
  return `${part()}-${part().slice(0, 4)}-4${part().slice(1, 4)}-8${part().slice(1, 4)}-${part()}${part().slice(0, 4)}`;
}

export function demoRunExportHref(runId) {
  return `/api/v1/demo/runs/${encodeURIComponent(String(runId || ''))}/export`;
}

async function readJsonSafe(response) {
  const text = await response.text();
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    return { error: text.slice(0, 200) };
  }
}

export const fetchDemoState = async (signal) => {
  if (!canUseLiveDemoApi()) {
    return { offline: true, reason: 'standalone' };
  }
  const response = await fetch('/api/v1/demo/state', {
    mode: 'same-origin',
    cache: 'no-store',
    signal,
  });
  if (!response.ok) {
    const body = await readJsonSafe(response);
    throw new Error(body.error || `Demo controller HTTP ${response.status}`);
  }
  const data = await response.json();
  if (typeof data.session === 'string' && data.session) {
    sessionToken = data.session;
  }
  const { session: _omit, ...snapshot } = data;
  return snapshot;
};

export const fetchDemoRun = async (runId, signal) => {
  if (!canUseLiveDemoApi() || !runId) return null;
  const response = await fetch(`/api/v1/demo/runs/${encodeURIComponent(String(runId))}`, {
    mode: 'same-origin',
    cache: 'no-store',
    signal,
  });
  if (!response.ok) {
    const body = await readJsonSafe(response);
    throw new Error(body.error || `Run lookup failed (HTTP ${response.status})`);
  }
  return response.json();
};

async function postDemoEndpoint(endpoint, bodyPayload, signal) {
  if (!canUseLiveDemoApi()) {
    throw new Error('Live demo commands require the local server.');
  }
  if (!sessionToken) {
    await fetchDemoState(signal);
  }
  const attempt = async () => fetch(endpoint, {
    method: 'POST',
    mode: 'same-origin',
    cache: 'no-store',
    headers: {
      'Content-Type': 'application/json',
      'X-Kargus-Session': sessionToken || '',
    },
    body: JSON.stringify(bodyPayload),
    signal,
  });

  let response = await attempt();
  if (response.status === 403) {
    sessionToken = null;
    await fetchDemoState(signal);
    response = await attempt();
  }
  const data = await readJsonSafe(response);
  if (!response.ok) {
    throw new Error(data.error || `Demo command failed (HTTP ${response.status})`);
  }
  return data;
}

export const sendDemoCommand = async (command, payload = {}, requestId = generateDemoRequestId(), signal) => {
  return postDemoEndpoint('/api/v1/demo/commands', {
    command,
    payload,
    request_id: requestId,
  }, signal);
};

export const uploadDemoWorkload = async (name, base64Content, requestId = generateDemoRequestId(), signal) => {
  return postDemoEndpoint('/api/v1/demo/uploads', {
    command: 'upload',
    payload: { name, content: base64Content },
    request_id: requestId,
  }, signal);
};

export function createDemoEventStream({ onEvent, onGap, onStatus } = {}) {
  if (!canUseLiveDemoApi() || typeof fetch !== 'function') {
    return { abort() {} };
  }
  let closed = false;
  let activeController = null;
  let reconnectTimer = null;
  let lastEventId = '';

  const pump = async () => {
    if (closed) return;
    activeController = new AbortController();
    try {
      const headers = { Accept: 'text/event-stream' };
      if (lastEventId) headers['Last-Event-ID'] = lastEventId;
      const response = await fetch('/api/v1/demo/events', {
        mode: 'same-origin',
        cache: 'no-store',
        headers,
        signal: activeController.signal,
      });
      const ctype = response.headers.get('content-type') || '';
      if (!response.ok || !ctype.includes('text/event-stream') || !response.body?.getReader) {
        await response.body?.cancel?.().catch(() => {});
        if (!closed) {
          onStatus?.(false);
          reconnectTimer = setTimeout(pump, 2500);
        }
        return;
      }
      onStatus?.(true);
      const reader = response.body.getReader();
      const decoder = new TextDecoder('utf-8');
      let buffer = '';
      for (;;) {
        const { value, done } = await reader.read();
        if (closed || done) break;
        buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, '\n');
        let sep;
        let lastEvent = null;
        let lastEventIdInChunk = '';
        let chunkCount = 0;
        let sawGap = null;
        while ((sep = buffer.indexOf('\n\n')) >= 0) {
          const block = buffer.slice(0, sep);
          buffer = buffer.slice(sep + 2);
          let eventType = 'message';
          let eventId = '';
          const dataLines = [];
          for (const line of block.split('\n')) {
            if (!line || line.startsWith(':')) continue;
            if (line.startsWith('event:')) eventType = line.slice(6).trim();
            else if (line.startsWith('id:')) eventId = line.slice(3).trim();
            else if (line.startsWith('data:')) dataLines.push(line.slice(5).trimStart());
          }
          if (eventId) lastEventId = eventId;
          if (!dataLines.length) continue;
          const raw = dataLines.join('\n');
          let parsed = null;
          try {
            parsed = JSON.parse(raw);
          } catch {
            parsed = { raw };
          }
          if (eventType === 'gap') sawGap = parsed;
          else {
            lastEvent = parsed;
            lastEventIdInChunk = eventId;
            chunkCount += 1;
          }
        }
        if (sawGap) onGap?.(sawGap);
        if (chunkCount > 0) onEvent?.(lastEvent, lastEventIdInChunk, chunkCount);
      }
      if (!closed) {
        reconnectTimer = setTimeout(pump, 500);
      }
    } catch {
      if (!closed) {
        onStatus?.(false);
        reconnectTimer = setTimeout(pump, 2500);
      }
    }
  };

  pump();

  return {
    abort() {
      closed = true;
      clearTimeout(reconnectTimer);
      activeController?.abort();
    },
  };
}

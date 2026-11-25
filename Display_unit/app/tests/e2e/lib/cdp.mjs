// Zero-dependency Chrome DevTools Protocol (CDP) client for K-ARGUS opaque-box E2E tests.
// Requires Node 20+ with `--experimental-websocket` (or Node 22+ native WebSocket).
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { hostname, tmpdir } from 'node:os';
import { join } from 'node:path';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const OWNER_FILE = 'kargus-e2e-owner.json';
const PROFILE_PREFIX = 'kargus-e2e-chrome-';

const KEY_DEFS = {
  Tab: { code: 'Tab', vkCode: 9 },
  Enter: { code: 'Enter', vkCode: 13, text: '\r', unmodifiedText: '\r' },
  Escape: { code: 'Escape', vkCode: 27 },
  Space: { key: ' ', code: 'Space', vkCode: 32, text: ' ', unmodifiedText: ' ' },
  ' ': { key: ' ', code: 'Space', vkCode: 32, text: ' ', unmodifiedText: ' ' },
  ArrowLeft: { code: 'ArrowLeft', vkCode: 37 },
  ArrowUp: { code: 'ArrowUp', vkCode: 38 },
  ArrowRight: { code: 'ArrowRight', vkCode: 39 },
  ArrowDown: { code: 'ArrowDown', vkCode: 40 },
  Home: { code: 'Home', vkCode: 36 },
  End: { code: 'End', vkCode: 35 },
};

export function findChrome() {
  const env = process.env.KARGUS_CHROME_BIN || process.env.CHROME_PATH || process.env.PUPPETEER_EXECUTABLE_PATH;
  if (env && existsSync(env)) return env;
  const home = process.env.HOME || process.env.USERPROFILE || '';
  const local = process.env.LOCALAPPDATA || '';
  const pf = process.env.PROGRAMFILES || 'C:\\Program Files';
  const pf86 = process.env['PROGRAMFILES(X86)'] || 'C:\\Program Files (x86)';
  const candidates = [
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
    '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
    '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
    join(home, 'Applications/Google Chrome.app/Contents/MacOS/Google Chrome'),
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/snap/bin/chromium',
    '/usr/bin/microsoft-edge',
    join(pf, 'Google/Chrome/Application/chrome.exe'),
    join(pf86, 'Google/Chrome/Application/chrome.exe'),
    join(local, 'Google/Chrome/Application/chrome.exe'),
  ];
  for (const candidate of candidates) {
    if (candidate && existsSync(candidate)) return candidate;
  }
  return null;
}

function isProcessAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

export function sweepProfiles(base) {
  let entries;
  try {
    entries = readdirSync(base);
  } catch {
    return;
  }
  const host = hostname();
  for (const name of entries) {
    if (!name.startsWith(PROFILE_PREFIX)) continue;
    const dir = join(base, name);
    try {
      const owner = JSON.parse(readFileSync(join(dir, OWNER_FILE), 'utf8'));
      if (owner.host !== host || !Number.isInteger(owner.pid)) continue;
      if (isProcessAlive(owner.pid) || isProcessAlive(owner.chrome)) continue;
      rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
    } catch {
      // Leave unfamiliar or in-use folders untouched.
    }
  }
}

export class Browser {
  static async launch({ width = 1440, height = 900, extraArgs = [] } = {}) {
    if (typeof WebSocket === 'undefined') {
      throw new Error(`WebSocket global missing (run Node 20+ with --experimental-websocket). Current: ${process.version}`);
    }
    const exe = findChrome();
    if (!exe) {
      throw new Error('No Chrome/Chromium executable found. Set KARGUS_CHROME_BIN or CHROME_PATH.');
    }

    const base = process.env.KARGUS_E2E_TMP || tmpdir();
    mkdirSync(base, { recursive: true });
    sweepProfiles(base);
    const dir = mkdtempSync(join(base, PROFILE_PREFIX));

    const writeOwner = (chromePid) => {
      try {
        writeFileSync(
          join(dir, OWNER_FILE),
          JSON.stringify({ host: hostname(), pid: process.pid, chrome: chromePid ?? null }),
        );
      } catch {
        // Best-effort owner tracking.
      }
    };
    writeOwner(null);

    let chromePid = 0;
    let cleaned = false;
    const drop = () => {
      if (cleaned) return;
      cleaned = true;
      try {
        if (chromePid) {
          if (process.platform === 'win32') {
            spawnSync('taskkill', ['/pid', String(chromePid), '/T', '/F'], { stdio: 'ignore' });
          } else {
            process.kill(chromePid, 'SIGKILL');
          }
        }
      } catch {
        // Ignore if already dead.
      }
      try {
        rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      } catch {
        // Best-effort profile cleanup.
      }
    };

    const onSignal = () => {
      drop();
      process.exit(130);
    };
    process.once('exit', drop);
    const sigs = ['SIGINT', 'SIGTERM', 'SIGHUP'];
    for (const sig of sigs) process.once(sig, onSignal);

    const args = [
      '--headless=new',
      '--remote-debugging-port=0',
      `--user-data-dir=${dir}`,
      '--disk-cache-size=16777216',
      '--media-cache-size=16777216',
      '--no-first-run',
      '--no-default-browser-check',
      '--mute-audio',
      '--hide-scrollbars',
      '--disable-background-timer-throttling',
      '--disable-renderer-backgrounding',
      '--disable-backgrounding-occluded-windows',
      '--disable-features=Translate,MediaRouter',
      '--disable-background-networking',
      '--force-color-profile=srgb',
      '--autoplay-policy=no-user-gesture-required',
      '--enable-unsafe-swiftshader',
      `--window-size=${width},${height}`,
      ...extraArgs,
      'about:blank',
    ];

    const proc = spawn(exe, args, { stdio: ['ignore', 'ignore', 'pipe'] });
    chromePid = proc.pid;
    writeOwner(chromePid);

    let wsUrl;
    try {
      wsUrl = await new Promise((resolve, reject) => {
        let buf = '';
        const timer = setTimeout(() => reject(new Error('Chrome did not start within 20s')), 20000);
        proc.stderr.on('data', (chunk) => {
          buf += chunk.toString();
          const match = buf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
          if (match) {
            clearTimeout(timer);
            resolve(match[1]);
          }
        });
        proc.on('exit', (code) => {
          clearTimeout(timer);
          reject(new Error(`Chrome exited early with code ${code}\n${buf.slice(-600)}`));
        });
      });
    } catch (err) {
      for (const sig of sigs) process.off(sig, onSignal);
      process.off('exit', drop);
      drop();
      throw err;
    }

    const browser = new Browser();
    browser.proc = proc;
    browser.dir = dir;
    browser.nextId = 1;
    browser.pending = new Map();
    browser.listeners = new Map();
    browser.closed = false;
    browser._cleanupHooks = () => {
      for (const sig of sigs) process.off(sig, onSignal);
      process.off('exit', drop);
    };
    browser._drop = drop;

    browser.ws = new WebSocket(wsUrl);
    await new Promise((resolve, reject) => {
      browser.ws.onopen = resolve;
      browser.ws.onerror = () => reject(new Error('CDP WebSocket connection failed'));
    });

    browser.ws.onmessage = (ev) => {
      const msg = JSON.parse(typeof ev.data === 'string' ? ev.data : Buffer.from(ev.data).toString('utf8'));
      if (msg.id && browser.pending.has(msg.id)) {
        const entry = browser.pending.get(msg.id);
        clearTimeout(entry.timer);
        browser.pending.delete(msg.id);
        if (msg.error) entry.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
        else entry.resolve(msg.result);
      } else if (msg.method) {
        const key = `${msg.sessionId || ''}|${msg.method}`;
        const set = browser.listeners.get(key);
        if (set) {
          for (const fn of [...set]) fn(msg.params);
        }
      }
    };

    const failAllPending = (reason) => {
      browser.closed = true;
      for (const [, entry] of browser.pending) {
        clearTimeout(entry.timer);
        entry.reject(new Error(reason));
      }
      browser.pending.clear();
    };
    browser.ws.onclose = () => failAllPending('CDP WebSocket closed');
    proc.on('exit', () => failAllPending('Chrome process exited'));

    return browser;
  }

  send(method, params = {}, sessionId, timeoutMs = 30000) {
    if (this.closed) {
      return Promise.reject(new Error(`CDP browser already closed before calling ${method}`));
    }
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP timeout: ${method}`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      const payload = sessionId ? { id, method, params, sessionId } : { id, method, params };
      this.ws.send(JSON.stringify(payload));
    });
  }

  on(sessionId, method, fn) {
    const key = `${sessionId || ''}|${method}`;
    if (!this.listeners.has(key)) this.listeners.set(key, new Set());
    this.listeners.get(key).add(fn);
    return () => this.listeners.get(key)?.delete(fn);
  }

  async newPage({
    width = 1440,
    height = 900,
    dsf = 1,
    mobile = false,
    reducedMotion = false,
    colorScheme,
  } = {}) {
    const { targetId } = await this.send('Target.createTarget', { url: 'about:blank', newWindow: true });
    const { sessionId } = await this.send('Target.attachToTarget', { targetId, flatten: true });
    const page = new Page(this, targetId, sessionId);
    await page.send('Page.enable');
    await page.send('Runtime.enable');
    await page.send('Log.enable');
    await page.send('Network.enable');
    await page.send('Accessibility.enable');
    await page.setViewport({ width, height, dsf, mobile });
    await page.setEmulatedMedia({ reducedMotion, colorScheme });
    return page;
  }

  async close() {
    if (this.closed && !this._drop) return;
    this.closed = true;
    try {
      await this.send('Browser.close', {}, undefined, 2500).catch(() => {});
    } catch {
      // Ignore.
    }
    try {
      this.ws?.close();
    } catch {
      // Ignore.
    }
    try {
      this.proc?.kill('SIGKILL');
    } catch {
      // Ignore.
    }
    await sleep(150);
    this._cleanupHooks?.();
    this._drop?.();
    this._cleanupHooks = null;
    this._drop = null;
  }
}

export class Page {
  constructor(browser, targetId, sessionId) {
    this.browser = browser;
    this.targetId = targetId;
    this.sessionId = sessionId;
    this.consoleErrors = [];
    this.consoleMessages = [];
    this.requests = [];
    this.responses = [];
    this.failedRequests = [];
    this._offs = [];

    this._offs.push(
      browser.on(sessionId, 'Runtime.exceptionThrown', (params) => {
        const text = (
          params.exceptionDetails?.exception?.description ||
          params.exceptionDetails?.text ||
          'Uncaught exception'
        ).slice(0, 500);
        this.consoleErrors.push(text);
        this.consoleMessages.push({ source: 'exception', level: 'error', text });
      }),
    );

    this._offs.push(
      browser.on(sessionId, 'Log.entryAdded', (params) => {
        const entry = params.entry || {};
        const text = String(entry.text || '').slice(0, 500);
        this.consoleMessages.push({ source: entry.source || 'log', level: entry.level || 'info', text });
        if (entry.level === 'error') {
          this.consoleErrors.push(`Log(${entry.source || 'browser'}): ${text}`);
        }
      }),
    );

    this._offs.push(
      browser.on(sessionId, 'Runtime.consoleAPICalled', (params) => {
        const text = (params.args || [])
          .map((arg) => arg.value ?? arg.description ?? arg.type ?? '')
          .join(' ')
          .slice(0, 500);
        this.consoleMessages.push({ source: 'console', level: params.type || 'log', text });
        if (params.type === 'error') {
          this.consoleErrors.push(`console.error: ${text}`);
        }
      }),
    );

    this._offs.push(
      browser.on(sessionId, 'Page.javascriptDialogOpening', () => {
        this.send('Page.handleJavaScriptDialog', { accept: false }).catch(() => {});
      }),
    );

    this._offs.push(
      browser.on(sessionId, 'Network.requestWillBeSent', (params) => {
        this.requests.push({
          requestId: params.requestId,
          url: params.request?.url || '',
          method: params.request?.method || 'GET',
          type: params.type || 'Other',
          timestamp: params.timestamp,
        });
      }),
    );

    this._offs.push(
      browser.on(sessionId, 'Network.responseReceived', (params) => {
        this.responses.push({
          requestId: params.requestId,
          url: params.response?.url || '',
          status: params.response?.status ?? 0,
          headers: params.response?.headers || {},
          mimeType: params.response?.mimeType || '',
        });
      }),
    );

    this._offs.push(
      browser.on(sessionId, 'Network.loadingFailed', (params) => {
        this.failedRequests.push({
          requestId: params.requestId,
          errorText: params.errorText || 'failed',
          canceled: Boolean(params.canceled),
        });
      }),
    );
  }

  send(method, params = {}, timeoutMs = 30000) {
    return this.browser.send(method, params, this.sessionId, timeoutMs);
  }

  clearRecordedNetwork() {
    this.requests.length = 0;
    this.responses.length = 0;
    this.failedRequests.length = 0;
  }

  clearConsoleErrors() {
    this.consoleErrors.length = 0;
    this.consoleMessages.length = 0;
  }

  async setViewport({ width, height, dsf = 1, mobile = false }) {
    this.viewport = { width, height, dsf, mobile };
    await this.send('Emulation.setDeviceMetricsOverride', {
      width,
      height,
      deviceScaleFactor: dsf,
      mobile: Boolean(mobile),
    });
    await this.send('Emulation.setTouchEmulationEnabled', { enabled: Boolean(mobile) });
  }

  async setEmulatedMedia({ reducedMotion, colorScheme } = {}) {
    const features = [];
    if (reducedMotion === true) {
      features.push({ name: 'prefers-reduced-motion', value: 'reduce' });
    } else if (reducedMotion === false) {
      features.push({ name: 'prefers-reduced-motion', value: 'no-preference' });
    }
    if (colorScheme === 'dark' || colorScheme === 'light') {
      features.push({ name: 'prefers-color-scheme', value: colorScheme });
    }
    if (features.length > 0) {
      await this.send('Emulation.setEmulatedMedia', { features });
    }
  }

  async goto(url, { timeoutMs = 25000, settleMs = 150 } = {}) {
    let off = () => {};
    let timer = null;
    let resolved = false;
    const loaded = new Promise((resolve) => {
      off = this.browser.on(this.sessionId, 'Page.loadEventFired', () => {
        if (!resolved) {
          resolved = true;
          clearTimeout(timer);
          resolve('load');
        }
      });
    });
    const timedOut = new Promise((resolve) => {
      timer = setTimeout(() => {
        if (!resolved) {
          resolved = true;
          resolve('timeout');
        }
      }, timeoutMs);
    });
    const nav = await this.send('Page.navigate', { url }, timeoutMs).catch((err) => ({ errorText: err.message }));
    if (nav?.errorText && !/ERR_ABORTED/.test(nav.errorText)) {
      resolved = true;
      clearTimeout(timer);
      off();
      throw new Error(`navigate: ${nav.errorText}`);
    }
    const how = !nav?.loaderId
      ? (resolved = true, clearTimeout(timer), 'same-document')
      : await Promise.race([loaded, timedOut]);
    off();
    if (settleMs > 0) await sleep(settleMs);
    await this.eval(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))).catch(() => {});
    return how;
  }

  async eval(fnOrExpr, arg) {
    const expression =
      typeof fnOrExpr === 'function'
        ? `(${fnOrExpr.toString()})(${arg === undefined ? '' : JSON.stringify(arg)})`
        : fnOrExpr;
    const res = await this.send(
      'Runtime.evaluate',
      { expression, awaitPromise: true, returnByValue: true },
      30000,
    );
    if (res.exceptionDetails) {
      const desc = res.exceptionDetails.exception?.description || res.exceptionDetails.text || 'Evaluation error';
      throw new Error(`page eval: ${desc}`);
    }
    return res.result?.value;
  }

  async pressKey(key, code, vkCode, modifiers = 0) {
    const def = KEY_DEFS[key] || {};
    const resolvedKey = def.key || key;
    const resolvedCode = code || def.code || key;
    const resolvedVk = vkCode ?? def.vkCode ?? (key.length === 1 ? key.toUpperCase().charCodeAt(0) : 0);
    const downPayload = {
      type: 'keyDown',
      key: resolvedKey,
      code: resolvedCode,
      windowsVirtualKeyCode: resolvedVk,
      modifiers,
      ...(def.text ? { text: def.text, unmodifiedText: def.unmodifiedText } : {}),
    };
    await this.send('Input.dispatchKeyEvent', downPayload);
    await this.send('Input.dispatchKeyEvent', {
      type: 'keyUp',
      key: resolvedKey,
      code: resolvedCode,
      windowsVirtualKeyCode: resolvedVk,
      modifiers,
    });
  }

  async typeText(text) {
    await this.send('Input.insertText', { text: String(text) });
  }

  async getAXTree() {
    return this.send('Accessibility.getFullAXTree');
  }

  async getMetrics() {
    await this.send('Performance.enable').catch(() => {});
    return this.send('Performance.getMetrics');
  }

  async screenshot({ path, format = 'png', quality = 80, fullPage = false, clip } = {}) {
    const params = { format, captureBeyondViewport: Boolean(fullPage) };
    if (format !== 'png') params.quality = quality;
    if (fullPage) {
      const metrics = await this.send('Page.getLayoutMetrics');
      const size = metrics.cssContentSize || metrics.contentSize;
      params.clip = {
        x: 0,
        y: 0,
        width: Math.ceil(size.width),
        height: Math.min(Math.ceil(size.height), 16000),
        scale: 1,
      };
    } else if (clip) {
      params.clip = { scale: 1, ...clip };
    }
    const { data } = await this.send('Page.captureScreenshot', params, 45000);
    if (path) writeFileSync(path, Buffer.from(data, 'base64'));
    return data;
  }

  async close() {
    for (const off of this._offs) {
      try {
        off();
      } catch {
        // Ignore.
      }
    }
    this._offs.length = 0;
    try {
      await this.browser.send('Target.closeTarget', { targetId: this.targetId }, undefined, 4000);
    } catch {
      // Ignore if browser already closing.
    }
  }
}

export { sleep };

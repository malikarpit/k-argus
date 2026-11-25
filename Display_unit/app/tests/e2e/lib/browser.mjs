// High-level opaque-box browser session and DOM/ARIA/keyboard helpers.
// Zero imports from `app/src/`.
import assert from 'node:assert/strict';
import { Browser, sleep } from './cdp.mjs';

export class BrowserPool {
  constructor() {
    this._browser = null;
  }

  async getBrowser() {
    if (!this._browser || this._browser.closed) {
      this._browser = await Browser.launch({ width: 1440, height: 900 });
    }
    return this._browser;
  }

  async withPage(optsOrFn, maybeFn) {
    const opts = typeof optsOrFn === 'function' ? {} : optsOrFn || {};
    const fn = typeof optsOrFn === 'function' ? optsOrFn : maybeFn;
    const browser = await this.getBrowser();
    const page = await browser.newPage(opts);
    try {
      return await fn(page);
    } finally {
      await page.eval(() => {
        try {
          localStorage.clear();
          sessionStorage.clear();
        } catch {
          // Ignore on about:blank or restricted frames.
        }
      }).catch(() => {});
      await page.close();
    }
  }

  async closeAll() {
    if (this._browser) {
      const b = this._browser;
      this._browser = null;
      await b.close();
    }
  }
}

export async function settle(page, frames = 2) {
  await page.eval((count) => {
    return new Promise((resolve) => {
      let left = count;
      const step = () => {
        if (--left <= 0) resolve();
        else requestAnimationFrame(step);
      };
      requestAnimationFrame(step);
    });
  }, frames);
}

function normalizeBaseUrl(rawUrl) {
  const base = rawUrl.split('#')[0];
  if (base.startsWith('http://') || base.startsWith('https://')) {
    return new URL(base).href;
  }
  return base;
}

export async function openHash(page, baseUrl, hash = '', { settleMs = 120 } = {}) {
  const targetHash = hash && !hash.startsWith('#') ? `#${hash}` : hash;
  const currentHref = await page.eval(() => location.href).catch(() => 'about:blank');
  const currentBase = currentHref === 'about:blank' ? 'about:blank' : normalizeBaseUrl(currentHref);
  const expectedBase = normalizeBaseUrl(baseUrl);

  if (currentHref === 'about:blank' || currentBase !== expectedBase) {
    await page.goto(expectedBase + targetHash, { settleMs });
    return;
  }

  const currentHash = await page.eval(() => location.hash);
  if (currentHash === targetHash) {
    await settle(page, 2);
    return;
  }
  await page.eval((nextHash) => {
    location.hash = nextHash;
  }, targetHash);
  await sleep(Math.min(settleMs, 80));
  await settle(page, 2);
}

export async function waitFor(fn, { timeoutMs = 8000, intervalMs = 50, message = 'Timed out waiting for condition' } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const result = await fn();
      if (result) return result;
    } catch (err) {
      lastError = err;
    }
    await sleep(intervalMs);
  }
  throw new Error(lastError ? `${message}: ${lastError.message}` : message);
}

export async function waitForSelector(page, selector, opts = {}) {
  return waitFor(
    () => page.eval((sel) => Boolean(document.querySelector(sel)), selector),
    { message: `Selector ${selector} did not appear`, ...opts },
  );
}

export async function waitForText(page, selector, matcher, opts = {}) {
  return waitFor(
    async () => {
      const value = await page.eval((sel) => document.querySelector(sel)?.textContent ?? null, selector);
      if (value === null) return false;
      if (matcher instanceof RegExp) return matcher.test(value) ? value : false;
      return value.includes(String(matcher)) ? value : false;
    },
    { message: `Text ${matcher} did not appear in ${selector}`, ...opts },
  );
}

export async function has(page, selector) {
  return page.eval((sel) => Boolean(document.querySelector(sel)), selector);
}

export async function count(page, selector) {
  return page.eval((sel) => document.querySelectorAll(sel).length, selector);
}

export async function text(page, selector) {
  const value = await page.eval((sel) => {
    const el = document.querySelector(sel);
    return el ? el.textContent : null;
  }, selector);
  if (value === null) throw new Error(`Missing element for text(): ${selector}`);
  return value.trim();
}

export async function innerText(page, selector) {
  const value = await page.eval((sel) => {
    const el = document.querySelector(sel);
    return el ? el.innerText : null;
  }, selector);
  if (value === null) throw new Error(`Missing element for innerText(): ${selector}`);
  return value.trim();
}

export async function attr(page, selector, name) {
  return page.eval(
    ([sel, attrName]) => {
      const el = document.querySelector(sel);
      return el ? el.getAttribute(attrName) : null;
    },
    [selector, name],
  );
}

export async function terms(page, containerSelector) {
  return page.eval((sel) => {
    const root = document.querySelector(sel);
    if (!root) return null;
    const out = {};
    for (const dt of root.querySelectorAll('dt')) {
      const dd = dt.nextElementSibling;
      out[dt.textContent.trim()] = dd ? dd.textContent.trim() : '';
    }
    return out;
  }, containerSelector);
}

export async function focus(page, selector) {
  const ok = await page.eval((sel) => {
    const el = document.querySelector(sel);
    if (!el) return false;
    el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    el.focus();
    return true;
  }, selector);
  if (!ok) throw new Error(`Cannot focus missing element: ${selector}`);
}

export async function click(page, selector) {
  const err = await page.eval((sel) => {
    const el = document.querySelector(sel);
    if (!el) return `Missing control: ${sel}`;
    if (el.disabled) return `Control disabled: ${sel}`;
    el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    el.focus({ preventScroll: true });
    el.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
    return null;
  }, selector);
  if (err) throw new Error(err);
  await settle(page, 2);
}

export async function keyboardActivate(page, selector, key = 'Enter') {
  await focus(page, selector);
  await page.pressKey(key);
  await settle(page, 2);
}

export async function fillInput(page, selector, value) {
  await focus(page, selector);
  await page.eval(
    ([sel, next]) => {
      const el = document.querySelector(sel);
      if (!el) throw new Error(`Missing input: ${sel}`);
      el.value = '';
      el.dispatchEvent(new Event('input', { bubbles: true }));
    },
    [selector, value],
  );
  if (value.length > 0) {
    await page.typeText(value);
  }
  await page.eval(
    ([sel, next]) => {
      const el = document.querySelector(sel);
      if (el && el.value !== next) {
        el.value = next;
        el.dispatchEvent(new Event('input', { bubbles: true }));
      }
    },
    [selector, value],
  );
  await settle(page, 2);
}

export async function selectValue(page, selector, value) {
  const err = await page.eval(
    ([sel, next]) => {
      const el = document.querySelector(sel);
      if (!el) return `Missing select: ${sel}`;
      el.focus();
      el.value = next;
      el.dispatchEvent(new Event('change', { bubbles: true }));
      return el.value === next ? null : `Select value ${next} not available in ${sel}`;
    },
    [selector, value],
  );
  if (err) throw new Error(err);
  await settle(page, 2);
}

export async function activeElementInfo(page) {
  return page.eval(() => {
    const el = document.activeElement;
    if (!el) return null;
    return {
      tag: el.tagName.toLowerCase(),
      id: el.id || '',
      text: (el.innerText || el.textContent || '').trim(),
      action: el.dataset?.action || '',
      dataId: el.dataset?.id || '',
      href: el.getAttribute?.('href') || '',
      ariaLabel: el.getAttribute?.('aria-label') || '',
    };
  });
}

export function assertNoConsoleErrors(page, contextLabel = '') {
  assert.equal(
    page.consoleErrors.length,
    0,
    `${contextLabel ? `${contextLabel}: ` : ''}Unexpected browser console errors: ${JSON.stringify(page.consoleErrors)}`,
  );
}

export function assertLocalRequestsOnly(page, baseUrl, contextLabel = '') {
  assert.ok(page.requests.length > 0, `${contextLabel ? `${contextLabel}: ` : ''}Expected at least 1 network request`);
  const isFile = baseUrl.startsWith('file:');
  const originPrefix = isFile ? baseUrl.split('#')[0] : new URL(baseUrl).origin + '/';
  for (const req of page.requests) {
    const ok = isFile
      ? req.url === originPrefix || req.url.startsWith(`${originPrefix}#`)
      : req.url.startsWith(originPrefix);
    assert.ok(ok, `${contextLabel ? `${contextLabel}: ` : ''}External/disallowed request URL: ${req.url}`);
  }
}

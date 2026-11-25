import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

const [driver, input, output] = process.argv.slice(2);
const { Browser } = await import(pathToFileURL(resolve(driver)));
const url = input.startsWith('http://') ? input : pathToFileURL(resolve(input)).href;
const browser = await Browser.launch({ extraArgs: ['--disable-background-networking'] });
const views = {
  overview: 'Demo investigation',
  analytics: 'Sample delivery accounting',
  workloads: 'Demo workload inventory',
  evidence: 'Evidence path',
  assessments: 'Assessment basis',
  decisions: 'Decision and recovery',
  coverage: 'Endpoint inspection',
};

try {
  if (output) await mkdir(output, { recursive: true });
  const page = await browser.newPage({ width: 1366, height: 768, reducedMotion: true });
  const requests = [];
  await page.send('Network.enable');
  browser.on(page.sessionId, 'Network.requestWillBeSent', event => requests.push(event.request.url));
  const collectorRequests = () => requests.filter(request => request.endsWith('/api/v1/inspection')).length;
  const poll = async (read, condition) => {
    for (let attempt = 0; attempt < 30; attempt++) {
      const value = await read();
      if (condition(value)) return value;
      await delay(40);
    }
    throw new Error('Expected browser state did not appear');
  };
  const route = () => page.eval(() => location.hash);
  const click = async selector => {
    const location = await page.eval(selector => {
      const control = document.querySelector(selector);
      if (!control || control.disabled) throw new Error('Unavailable control: ' + selector);
      control.scrollIntoView({ block: 'center' });
      const box = control.getBoundingClientRect();
      return { x: box.x + box.width / 2, y: box.y + box.height / 2 };
    }, selector);
    for (const type of ['mousePressed', 'mouseReleased']) {
      await page.send('Input.dispatchMouseEvent', { ...location, type, button: 'left', clickCount: 1 });
    }
  };
  const go = async hash => {
    await page.eval(hash => { location.hash = hash; }, hash);
    await poll(route, value => value === hash);
    const [, , destination, selection = ''] = hash.split('/');
    await poll(() => page.eval(() => {
      const workspace = document.querySelector('.demo-workspace');
      return [workspace?.dataset.demoView, workspace?.dataset.demoSelection];
    }), value => value[0] === destination && value[1] === selection);
  };
  const assertDemo = async label => {
    const current = await poll(() => page.eval(() => ({
      source: document.querySelector('.statusbar strong')?.innerText,
      body: document.querySelector('.demo-workspace')?.innerText,
      collector: document.querySelector('#collector-summary, #live-telemetry, #live-receipts') !== null,
      width: innerWidth,
      scrollWidth: document.documentElement.scrollWidth,
    })), value => value.source === 'Demo data' && value.body?.includes(label));
    assert.equal(current.source, 'Demo data');
    assert.ok(current.body.includes(label), label);
    assert.ok(current.body.includes('DEMO-001'), 'scenario stays visible');
    assert.equal(current.collector, false, 'source surfaces remain separate');
    assert.ok(current.scrollWidth <= current.width, 'document fits the viewport');
  };

  await page.goto(url, { timeoutMs: 5000, settleMs: 450 });
  assert.equal(await route(), '#/overview');
  await poll(() => page.eval(() => !document.querySelector('.demo-workspace')), Boolean);
  const entryRequests = collectorRequests();
  await click('a[href="#/demo/overview"]');
  await poll(route, value => value === '#/demo/overview');
  await assertDemo(views.overview);
  if (output) await page.screenshot({ path: join(output, 'desktop-demo-overview.png'), format: 'png' });
  await click('a[href="#/demo/workloads/demo-node-09"]');
  await poll(route, value => value === '#/demo/workloads/demo-node-09');
  await assertDemo('Last sample expired');
  assert.equal(await page.eval(() => document.activeElement.id), 'demo-selection-heading');
  assert.equal(await page.eval(() => document.querySelector('.demo-detail').innerText.includes('demo-mnt-07')), false);
  await page.eval(() => {
    const filter = document.querySelector('#demo-node-query');
    filter.focus();
    filter.value = 'relay';
    filter.dispatchEvent(new Event('input', { bubbles: true }));
  });
  await assertDemo('1 of 10 nodes');
  assert.equal(await page.eval(() => document.activeElement.id), 'demo-node-query');
  await click('[data-action="DEMO_NODE_CLEAR"]');
  await assertDemo('10 of 10 nodes');

  await click('.destination-nav [data-value="evidence"]');
  await poll(route, value => value === '#/demo/evidence');
  await click('a[href="#/demo/evidence/receipt"]');
  await poll(route, value => value === '#/demo/evidence/receipt');
  await assertDemo('Assessor receipt');
  assert.equal(await page.eval(() => document.activeElement.innerText), 'Assessor receipt');
  if (output) await page.screenshot({ path: join(output, 'desktop-demo-evidence.png'), format: 'png' });
  await page.eval(() => history.back());
  await poll(route, value => value === '#/demo/evidence');
  await assertDemo('Origin observation');

  await go('#/demo/decisions');
  await click('.case-handoff summary');
  assert.equal(await page.eval(() => document.querySelector('.case-handoff').open), true);
  assert.match(await page.eval(() => document.querySelector('#case-handoff-text').value), /^Demo data — simulated investigation/);
  await click('[data-action="COPY_HANDOFF"]');
  await poll(() => page.eval(() => document.querySelector('#handoff-result').innerText), value => /copied|selected/.test(value));
  assert.equal(collectorRequests(), entryRequests, 'navigating demo pages never polls Linux');

  for (const width of [1366, 1024, 736, 390, 320]) {
    await page.setViewport({ width, height: 844 });
    for (const [destination, label] of Object.entries(views)) {
      await go('#/demo/' + destination);
      await assertDemo(label);
    }
  }
  await page.setViewport({ width: 390, height: 844 });
  await page.eval(() => {
    const picker = document.querySelector('[data-action="DESTINATION_PICK"]');
    picker.value = 'overview';
    picker.dispatchEvent(new Event('change', { bubbles: true }));
  });
  await poll(route, value => value === '#/demo/overview');
  await assertDemo(views.overview);
  if (output) await page.screenshot({ path: join(output, 'mobile-demo-overview.png'), format: 'png' });
  await click('[data-action="THEME"]');
  assert.equal(await page.eval(() => document.querySelector('.workbench').classList.contains('theme-dark')), true);
  await assertDemo(views.overview);
  await click('a[href="#/overview"]');
  await poll(route, value => value === '#/overview');
  await poll(() => page.eval(() => !document.querySelector('.demo-workspace')), Boolean);
  if (input.startsWith('http://')) await poll(collectorRequests, count => count > entryRequests);
  else assert.equal(requests.some(request => /^https?:/.test(request)), false);
  assert.equal(page.consoleErrors.length, 0);
  console.log('PASS seven demo destinations, five widths, bookmark and Back, focus, copy, theme, and source isolation');
} finally {
  await browser.close();
}

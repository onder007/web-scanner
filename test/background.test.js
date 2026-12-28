// test/background.test.js
// Loads the service worker with a fake chrome API. Run: npm test

import { test } from 'node:test';
import assert from 'node:assert/strict';

const sessionData = {};
const listeners = [];
const requestListeners = [];
const area = (data) => ({
  get: async () => structuredClone(data),
  set: async (items) => { Object.assign(data, structuredClone(items)); },
  remove: async (key) => { delete data[key]; },
});
// Every chrome API not listed below is a silent no-op.
const stub = (known = {}) => new Proxy(function () {}, {
  get: (_, key) => (key === 'then' ? undefined : (known[key] ??= stub())),
  apply: () => Promise.resolve(),
});
globalThis.chrome = stub({
  runtime: stub({ onMessage: { addListener: (fn) => listeners.push(fn) } }),
  storage: stub({ local: area({}), sync: area({}), session: area(sessionData) }),
  permissions: stub({ contains: async () => true }),
  webRequest: stub({ onCompleted: stub({ addListener: (fn) => requestListeners.push(fn) }) }),
});
globalThis.fetch = async () => new Response('<html><body>ok</body></html>', { headers: { 'content-type': 'text/html' } });

// A fresh query string re-runs the module, like a worker restart.
let worker = 0;
async function startWorker() {
  await import(`../src/background.js?${++worker}`);
  const listener = listeners.at(-1);
  return (action, data = {}) => new Promise((resolve) => listener({ action, ...data }, {}, resolve));
}
async function scan(send, url) {
  await send('start_security_scan', { url });
  for (;;) {
    const state = await send('get_security_state');
    if (!state.isRunning) return state;
    await new Promise((r) => setTimeout(r, 20));
  }
}

test('the security report survives a worker restart', async () => {
  const before = await scan(await startWorker(), 'https://a.example/');
  assert.ok(before.findings.length > 0);
  const after = await (await startWorker())('get_security_state');
  assert.equal(after.findings.length, before.findings.length);
});

test('no body from the scanned site is read past its limit', async () => {
  const realFetch = globalThis.fetch;
  const bodies = [];
  // No Content-Length; 16 MB unless the reader cancels.
  globalThis.fetch = async () => {
    const body = { read: 0, cancelled: false };
    bodies.push(body);
    const chunk = new Uint8Array(64 * 1024).fill(97);
    return new Response(new ReadableStream({
      pull(c) {
        if (body.read >= 16 * 1024 * 1024) return c.close();
        body.read += chunk.length;
        c.enqueue(chunk);
      },
      cancel() { body.cancelled = true; },
    }), { headers: { 'content-type': 'text/html' } });
  };
  try {
    await scan(await startWorker(), 'https://big.example/');
  } finally {
    globalThis.fetch = realFetch;
  }
  assert.ok(bodies.length > 1);
  assert.deepEqual(bodies.filter((b) => b.read > 6 * 1024 * 1024), []);
});

test('a security scan leaves the target of a running Network Inspector alone', async () => {
  chrome.storage.local.set({ isNetworkLoggingEnabled: true, networkTargetHost: 'watched.example' });
  const send = await startWorker();
  assert.equal((await scan(send, 'https://other.example/')).networkTargetHost, 'watched.example');
});

test('the Network Inspector needs a site and records that site only', async () => {
  await chrome.storage.local.remove('networkTargetHost');
  await chrome.storage.local.set({ isNetworkLoggingEnabled: true }); // left on by an older version, without a site
  const send = await startWorker();
  const request = (url, initiator) => requestListeners.at(-1)({ url, initiator, tabId: 7, method: 'GET', statusCode: 200, type: 'image' });
  const logged = async () => (await send('get_security_state')).networkLogs.map((l) => l.url);

  await send('get_security_state');
  request('https://private.example/inbox');
  assert.deepEqual(await logged(), []);
  assert.equal((await send('toggle_network_logging', { enabled: true })).error, 'no_site');

  assert.equal((await send('toggle_network_logging', { enabled: true, targetUrl: 'https://www.shop.example/' })).ok, true);
  request('https://private.example/inbox');
  request('https://notshop.example/');
  request('https://shop.example/cart');
  request('https://cdn.example/app.js', 'https://www.shop.example');
  assert.deepEqual(await logged(), ['https://cdn.example/app.js', 'https://shop.example/cart']);
});

// Runnable offline Remote Config Web SDK example using Playwright + Fireemu Test World.
//
// Proves:
// 1. Local Firebase Web SDK ESM bundles are served from node_modules/firebase with no bundler.
// 2. Outbound network requests are blocked except localhost and the scoped Installations fixture.
// 3. Initial template publish -> Web SDK fetchAndActivate() hits Fireemu's local control endpoint.
// 4. Subsequent template publish -> Web SDK onConfigUpdate() receives a real-time invalidation
//    from Fireemu and activates the updated parameter value.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { chromium } from 'playwright';
import { withTestWorld } from '../../npm/fireemu/testing.mjs';

const require = createRequire(import.meta.url);
const SDK_FILES = new Set([
  'firebase-app.js',
  'firebase-remote-config.js',
  'firebase-installations.js',
]);

function loadLocalFirebaseBundles() {
  const firebaseDir = dirname(require.resolve('firebase/package.json'));
  const bundles = new Map();
  for (const file of SDK_FILES) {
    bundles.set(`/sdk/${file}`, readFileSync(join(firebaseDir, file)));
  }
  return bundles;
}

function attachOfflineInstallationsFixture(page, log) {
  const fid = 'c0ffee0011223344556677';
  const authToken = {
    token: 'local-fis-auth-token',
    expiresIn: '604800s',
  };

  return page.route('**/*', async route => {
    const url = new URL(route.request().url());

    // Allow localhost traffic (the local test page, local SDK bundles, and Fireemu control endpoint).
    if (url.hostname === '127.0.0.1' || url.hostname === 'localhost') {
      if (url.pathname.includes('/namespaces/firebase:')) {
        log.fireemu.push(`${route.request().method()} ${url.pathname}`);
      }
      return route.continue();
    }

    // Scoped synthetic Firebase Installations fixture for offline browser tests.
    if (url.hostname === 'firebaseinstallations.googleapis.com') {
      log.installations.push(`${route.request().method()} ${url.pathname}`);
      if (route.request().method() === 'POST' && url.pathname.endsWith('/installations')) {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          headers: { 'access-control-allow-origin': '*' },
          body: JSON.stringify({
            name: `${url.pathname.slice(4)}/${fid}`,
            fid,
            refreshToken: 'local-fis-refresh-token',
            authToken,
          }),
        });
      }
      if (route.request().method() === 'POST' && url.pathname.endsWith('/authTokens:generate')) {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          headers: { 'access-control-allow-origin': '*' },
          body: JSON.stringify(authToken),
        });
      }
      if (route.request().method() === 'DELETE') {
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          headers: { 'access-control-allow-origin': '*' },
          body: '{}',
        });
      }
    }

    // Block all other outbound requests to enforce offline execution.
    log.blocked.push(url.href);
    return route.abort('internetdisconnected');
  });
}

async function publishTemplate(world, etag, welcomeBanner) {
  const res = await fetch(
    `${world.endpoints.control.url}/v1/projects/${world.projectId}/remoteConfig`,
    {
      method: 'PUT',
      headers: {
        authorization: `Bearer ${world.environment.FIREEMU_CONTROL_TOKEN}`,
        'content-type': 'application/json',
        'if-match': etag,
      },
      body: JSON.stringify({
        parameters: {
          welcome_banner: { defaultValue: { value: welcomeBanner } },
        },
      }),
    },
  );
  assert.equal(res.status, 200, `publish failed: ${await res.text()}`);
  return res.headers.get('etag');
}

async function main() {
  const bundles = loadLocalFirebaseBundles();
  await withTestWorld({ projectId: 'demo-rc-offline', services: ['firestore'] }, async world => {
    const etag1 = await publishTemplate(world, '*', 'Hello offline v1');

    const pageHtml = `<!doctype html><html><body><script type="module">
      window.FIREBASE_REMOTE_CONFIG_URL_BASE = ${JSON.stringify(world.endpoints.control.url)};
      import { initializeApp } from '/sdk/firebase-app.js';
      import { getRemoteConfig, fetchAndActivate, getValue, onConfigUpdate, activate } from '/sdk/firebase-remote-config.js';

      const app = initializeApp({
        apiKey: 'demo-api-key',
        appId: '1:123456789012:web:abcdef123456',
        projectId: ${JSON.stringify(world.projectId)},
      });
      const rc = getRemoteConfig(app);
      rc.settings.minimumFetchIntervalMillis = 0;

      window.__runFlow = async () => {
        await fetchAndActivate(rc);
        const initial = getValue(rc, 'welcome_banner').asString();
        const updatedPromise = new Promise((resolve, reject) => {
          const timer = setTimeout(() => reject(new Error('timed out waiting for Remote Config real-time update')), 10_000);
          const unsub = onConfigUpdate(rc, {
            next: async () => {
              try {
                await activate(rc);
                clearTimeout(timer);
                unsub();
                resolve(getValue(rc, 'welcome_banner').asString());
              } catch (err) {
                clearTimeout(timer);
                unsub();
                reject(err);
              }
            },
            error: err => {
              clearTimeout(timer);
              unsub();
              reject(err);
            },
          });
        });
        window.__awaitUpdate = () => updatedPromise;
        return initial;
      };
    </script></body></html>`;

    const server = http.createServer((req, res) => {
      const bundle = bundles.get(req.url);
      if (bundle) {
        res.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8' });
        res.end(bundle);
        return;
      }
      if (req.url === '/') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end(pageHtml);
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();

    let browser;
    try {
      browser = await chromium.launch();
      const page = await browser.newPage();
      const log = { installations: [], fireemu: [], blocked: [] };
      await attachOfflineInstallationsFixture(page, log);
      await page.goto(`http://127.0.0.1:${port}/`);

      const initial = await page.evaluate(() => window.__runFlow());
      assert.equal(initial, 'Hello offline v1');

      await publishTemplate(world, etag1, 'Hello offline v2');
      const updated = await page.evaluate(() => window.__awaitUpdate());
      assert.equal(updated, 'Hello offline v2');

      assert.ok(log.installations.length > 0, 'expected Installations fixture exchanges');
      assert.ok(log.fireemu.length >= 2, 'expected Fireemu fetch and stream exchanges');
      assert.deepEqual(log.blocked, [], 'no unexpected outbound traffic allowed');
    } finally {
      if (browser) await browser.close();
      server.closeAllConnections?.();
      server.close();
    }
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch(err => {
    console.error(err);
    process.exitCode = 1;
  });
}

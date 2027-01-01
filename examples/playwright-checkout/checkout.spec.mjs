import http from 'node:http';
import { test as base, expect } from '@playwright/test';
import { createFireemuFixtures } from 'fireemu/playwright';
import { build } from 'esbuild';

async function checkout(page) {
  const bundle = await build({ entryPoints: ['checkout.js'], bundle: true, write: false });
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><button>Checkout</button><output></output>');
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    await page.goto(`http://127.0.0.1:${server.address().port}/`);
    await page.addScriptTag({ content: bundle.outputFiles[0].text });
    await page.getByRole('button', { name: 'Checkout' }).click();
    await expect(page.locator('output')).toHaveText('submitted');
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
}

const test = base.extend(createFireemuFixtures({ services: ['auth', 'firestore'] }));

test('authenticated checkout', async ({ page, fireemu }) => {
  await fireemu.wireBrowser(page);
  await checkout(page);
  await fireemu.awaitIdle({ failOnError: true });
});

base('CLI checkout diagnostics', async ({ page }) => {
  base.skip(!process.env.FIREEMU_CONTROL_URL, 'Run npm run diagnose for the CLI-owned daemon');
  const auth = new URL('http://' + process.env.FIREBASE_AUTH_EMULATOR_HOST);
  const db = new URL('http://' + process.env.FIRESTORE_EMULATOR_HOST);
  await page.addInitScript(config => { window.__FIREEMU__ = config; }, {
    sdkConfig: { projectId: 'demo-checkout', apiKey: 'demo-key' },
    endpoints: { auth: { url: auth.origin }, firestore: { host: db.hostname, port: Number(db.port) } },
  });
  await checkout(page);
});

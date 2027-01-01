import assert from 'node:assert/strict';
import test from 'node:test';
import { initializeApp, deleteApp } from 'firebase-admin/app';
import { getFirestore } from 'firebase-admin/firestore';

test('store an order through the inherited emulator endpoint', async () => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST ?? '', /^(127\.0\.0\.1|localhost|\[::1\]):\d+$/);
  const app = initializeApp({ projectId: 'demo-migration' });
  try {
    const order = getFirestore(app).doc('orders/one');
    await order.set({ total: 42 });
    assert.equal((await order.get()).get('total'), 42);
  } finally {
    await deleteApp(app);
  }
});

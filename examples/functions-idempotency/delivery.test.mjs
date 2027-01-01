import assert from 'node:assert/strict';
import test from 'node:test';
import { withTestWorld } from 'fireemu/testing';
import { initializeApp, deleteApp } from 'firebase-admin/app';
import { getFirestore } from 'firebase-admin/firestore';

test('duplicate deliveries and later retries preserve the first receipt', async () => {
  await withTestWorld({
    services: ['firestore', 'functions'],
    clockStart: '2026-01-01T00:00:00Z',
    functionsSnapshotMode: 'symlink-deps',
  }, async world => {
    const restore = world.injectEnv();
    const app = initializeApp({ projectId: world.projectId });
    try {
      const db = getFirestore(app);
      const order = db.doc('orders/a');
      await world.faults.set([{
        match: { operation: 'functions.deliver', function: 'issueReceipt', nth: 1 },
        action: { type: 'duplicate', count: 1 },
      }]);
      await order.create({ total: 42 });
      await world.awaitIdle({ failOnError: true });
      assert.equal((await world.faults.get()).fired.length, 1);
      await world.faults.clear();
      await world.clock.advance('PT5M');
      await order.delete();
      await order.create({ total: 42 });
      await world.awaitIdle({ failOnError: true });
      const receipts = await db.collection('receipts').get();
      assert.deepEqual(receipts.docs.map(doc => [doc.id, doc.data()]), [
        ['a', { total: 42, issuedAt: Date.parse('2026-01-01T00:00:00Z') }],
      ]);
    } finally {
      restore();
      await deleteApp(app);
    }
  });
});

import { afterAll, beforeAll, beforeEach, expect, test } from 'vitest';
import { useTestWorld } from 'fireemu/vitest';
import { deleteApp, initializeApp } from 'firebase/app';
import { connectAuthEmulator, getAuth, signInAnonymously } from 'firebase/auth';
import { collection, connectFirestoreEmulator, doc, getDocs, getFirestore, orderBy, query, setDoc, where } from 'firebase/firestore/lite';

const suite = useTestWorld({ services: ['auth', 'firestore'] }, { beforeAll, beforeEach, afterAll });

async function checkOrders(total) {
  const world = await suite.world.clone();
  try {
    const app = initializeApp(world.sdkConfig, 'shop-' + total);
    try {
      const auth = getAuth(app);
      connectAuthEmulator(auth, world.endpoints.auth.url);
      const db = getFirestore(app);
      const { host, port } = world.endpoints.firestore;
      connectFirestoreEmulator(db, host, port);
      const { user } = await signInAnonymously(auth);
      const orders = collection(db, 'orders');
      const ref = doc(orders, 'same-id');
      await expect(setDoc(ref, { owner: 'someone-else', total })).rejects.toMatchObject({ code: 'permission-denied' });
      await setDoc(ref, { owner: user.uid, total });
      const mine = where('owner', '==', user.uid);
      const result = await getDocs(query(orders, mine, orderBy('total', 'desc')));
      expect(result.docs.map(row => row.data().total)).toEqual([total]);
      await expect(getDocs(query(orders, mine, orderBy('createdAt', 'desc'))))
        .rejects.toMatchObject({ code: 'failed-precondition' });
    } finally {
      await deleteApp(app);
    }
  } finally {
    await world.dispose();
  }
}

test('each clone can create the same order once', async () => {
  const results = await Promise.allSettled([checkOrders(10), checkOrders(20)]);
  for (const result of results) if (result.status === 'rejected') throw result.reason;
}, 30000);

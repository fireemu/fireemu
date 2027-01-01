import { initializeApp } from 'firebase/app';
import { connectAuthEmulator, getAuth, signInAnonymously } from 'firebase/auth';
import { connectFirestoreEmulator, doc, getDoc, getFirestore, setDoc } from 'firebase/firestore/lite';

const { sdkConfig, endpoints } = window.__FIREEMU__;
const app = initializeApp(sdkConfig);
const auth = getAuth(app);
connectAuthEmulator(auth, endpoints.auth.url);
const db = getFirestore(app);
connectFirestoreEmulator(db, endpoints.firestore.host, endpoints.firestore.port);

document.querySelector('button').onclick = async event => {
  event.target.disabled = true;
  const { user } = await signInAnonymously(auth);
  const order = doc(db, 'orders', user.uid);
  await setDoc(order, { status: 'submitted' });
  document.querySelector('output').textContent = (await getDoc(order)).data().status;
};

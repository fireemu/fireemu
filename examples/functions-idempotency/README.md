# Issue one receipt per order

Use Node.js 22.12+ on Linux or macOS. Install both the test dependencies and the worker's dependencies.

```sh
npm install
npm --prefix functions install
npm test
```

The fault plan duplicates the first Firestore delivery. The test checks that the fault fired, advances virtual time by five minutes and recreates the order to simulate a later business retry with a new event ID. The receipt must retain its original timestamp and total.

The order ID is the idempotency key. Atomic create protects the receipt document. Only ALREADY_EXISTS is acknowledged as a replay. For an external payment, the payment provider would also need to enforce the key.

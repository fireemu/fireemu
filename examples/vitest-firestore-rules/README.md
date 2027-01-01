# Test Firestore Rules in parallel

Use Node.js 22.12+ from this directory.

```sh
npm install
npm test
```

Vitest owns a parent world. Two clones sign in anonymously and create the same document with different totals. Each must reject a forged owner and return only its own total. The strict profile accepts the owner/total query using the checked-in index and rejects the owner/createdAt query with `failed-precondition`. Add that second index to see the negative assertion fail.

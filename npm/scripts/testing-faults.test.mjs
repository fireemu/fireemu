import assert from 'node:assert/strict';
import test from 'node:test';
import { createFaults } from '../fireemu/testing-faults.mjs';

const PLAN = '/v1/sessions/default/faultPlan';
const rule = Object.freeze({ match: { operation: 'firestore.commit', nth: 1 }, action: { type: 'returnError', code: 'ABORTED' } });

function recorder(answer) {
  const calls = [];
  return { calls, faults: createFaults(async (...call) => { calls.push(call); return answer; }) };
}

test('faults use the fault plan route of the session', async () => {
  const answer = { session: 'default' };
  const { calls, faults } = recorder(answer);
  assert.equal(Object.isFrozen(faults), true);
  assert.equal(await faults.set([rule]), answer);
  assert.equal(await faults.get(), answer);
  assert.equal(await faults.clear(), undefined);
  assert.deepEqual(calls, [['PUT', PLAN, { rules: [rule] }], ['GET', PLAN], ['DELETE', PLAN]]);
});

test('faults.set rejects anything but an array before it reaches the daemon', async () => {
  const { calls, faults } = recorder();
  for (const rules of [undefined, null, rule, { rules: [rule] }, 'firestore.commit']) {
    await assert.rejects(faults.set(rules), { name: 'TypeError', message: /takes an array/ });
  }
  assert.deepEqual(calls, []);
});

test('faults pass on a refusal of the daemon', async () => {
  const refusal = Object.assign(Error('control 400'), { status: 400 });
  const faults = createFaults(async () => { throw refusal; });
  for (const call of [() => faults.set([rule]), () => faults.get(), () => faults.clear()]) await assert.rejects(call, refusal);
});

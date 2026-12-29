import assert from "node:assert/strict";
import test from "node:test";
import { scheduleTaskDeadline } from "./femu_task_deadline.mjs";

const cap = 2_147_483_647;
const nanosPerMillisecond = 1_000_000n;

function simulatedClock() {
  let now = 0n;
  let pending;
  return {
    now: () => now,
    advanceTo: (instant) => { now = instant; },
    set(callback, millis) {
      assert.equal(pending, undefined);
      assert(millis >= 0 && millis <= cap);
      pending = { callback, millis };
      return pending;
    },
    clear(timer) {
      if (pending === timer) pending = undefined;
    },
    nextDelay: () => pending?.millis,
    fireAt(instant) {
      const { callback } = pending;
      pending = undefined;
      now = instant;
      callback();
    },
  };
}

test("a task over the timer limit expires only after the last slice", () => {
  const clock = simulatedClock();
  let expiries = 0;
  const seconds = 2_147_484n;
  scheduleTaskDeadline(String(seconds), () => expiries++, clock);
  assert.equal(clock.nextDelay(), cap);
  clock.fireAt(BigInt(cap) * nanosPerMillisecond);
  assert.equal(expiries, 0);
  assert.equal(clock.nextDelay(), 353);
  clock.fireAt(seconds * 1_000_000_000n - 1n);
  assert.equal(expiries, 0);
  assert.equal(clock.nextDelay(), 1);
  clock.fireAt(seconds * 1_000_000_000n);
  assert.equal(expiries, 1);
  assert.equal(clock.nextDelay(), undefined);
});

test("the full unsigned deadline stays exact and cancellation clears its slice", () => {
  const clock = simulatedClock();
  const seconds = 18_446_744_073_709_551_615n;
  const cancel = scheduleTaskDeadline(String(seconds), () => assert.fail("expired too early"), clock);
  assert.equal(clock.nextDelay(), cap);
  clock.fireAt((seconds - 1n) * 1_000_000_000n);
  assert.equal(clock.nextDelay(), 1000);
  cancel();
  assert.equal(clock.nextDelay(), undefined);
});

test("a zero deadline expires once without retaining a timer", () => {
  const clock = simulatedClock();
  let expiries = 0;
  const cancel = scheduleTaskDeadline("0", () => expiries++, clock);
  assert.equal(expiries, 1);
  cancel();
  assert.equal(clock.nextDelay(), undefined);
});

test("the effective attempt budget can expire before dispatch", () => {
  const clock = simulatedClock();
  let expired = 0;
  scheduleTaskDeadline("60", () => expired++, clock, 1001);
  assert.equal(clock.nextDelay(), 1001);
  clock.fireAt(1001n * nanosPerMillisecond - 1n);
  assert.equal(expired, 0);
  clock.fireAt(1001n * nanosPerMillisecond);
  assert.equal(expired, 1);
});

test("a null budget preserves the delivery deadline", () => {
  const clock = simulatedClock();
  const cancel = scheduleTaskDeadline("60", () => assert.fail("early timeout"), clock, null);
  assert.equal(clock.nextDelay(), 60000);
  cancel();
});

test("response completion checks the clock even before a delayed timer fires", () => {
  for (const offset of [-1n, 0n, 1n]) {
    const clock = simulatedClock();
    const cancel = scheduleTaskDeadline("60", () => assert.fail("timer did not run"), clock, 1000);
    clock.advanceTo(1_000_000_000n + offset);
    assert.equal(cancel(), offset >= 0n);
    assert.equal(clock.nextDelay(), undefined);
  }
});

import { clearTimeout, setTimeout } from "node:timers";

const nowNanos = process.hrtime.bigint;
const maxDelayMs = 2_147_483_647n;
const nanosPerMillisecond = 1_000_000n;
const nativeClock = { now: nowNanos, set: setTimeout, clear: clearTimeout };

// Node clamps an oversized timeout to one millisecond. Keep the actual deadline
// separately and arm only one representable slice at a time.
export function scheduleTaskDeadline(seconds, expire, clock = nativeClock) {
  const deadline = clock.now() + BigInt(seconds) * 1_000_000_000n;
  let timer;
  function arm() {
    timer = undefined;
    const remaining = deadline - clock.now();
    if (remaining <= 0n) {
      expire();
      return;
    }
    const millis = (remaining + nanosPerMillisecond - 1n) / nanosPerMillisecond;
    timer = clock.set(arm, Number(millis < maxDelayMs ? millis : maxDelayMs));
  }
  arm();
  return () => {
    if (timer !== undefined) {
      clock.clear(timer);
      timer = undefined;
    }
  };
}

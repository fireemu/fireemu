import { afterEach, expect, it, vi } from "vitest";
import { subscribe } from "./client";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

it.each(["reset", ""])("retries closed watches with capped delays (%s)", async (event) => {
  vi.useFakeTimers();
  const fetch = vi.fn(async () => new Response(event ? "event: reset\ndata: {}\n\n" : ""));
  vi.stubGlobal("fetch", fetch);
  const receive = vi.fn();
  const close = vi.fn();
  const stop = subscribe("firestore/watch", receive, close, true);
  for (let i = 0; i < 10; i++) {
    await vi.advanceTimersByTimeAsync(Math.min(250 * 2 ** i, 10000) - 1);
    expect(fetch).toHaveBeenCalledTimes(i + 1);
    expect(close).toHaveBeenCalledTimes(i + 1);
    if (event) expect(receive).toHaveBeenCalledTimes(i + 1);
    await vi.advanceTimersByTimeAsync(1);
  }
  stop();
  expect(vi.getTimerCount()).toBe(0);
  await vi.advanceTimersByTimeAsync(20000);
  expect(fetch).toHaveBeenCalledTimes(11);
});

it.each([9999, 10000])("resets delay only after a stable watch (%i ms)", async (age) => {
  vi.useFakeTimers();
  const encoder = new TextEncoder();
  const fetch = vi.fn(async () => new Response(""));
  fetch
    .mockImplementationOnce(async () => new Response(""))
    .mockImplementationOnce(async () => {
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(encoder.encode("event: ready\ndata: {}\n\n"));
          setTimeout(() => controller.close(), age);
        },
      });
      return new Response(body);
    });
  vi.stubGlobal("fetch", fetch);
  const stop = subscribe("firestore/watch", vi.fn(), vi.fn(), true);
  await vi.advanceTimersByTimeAsync(250 + age + (age === 10000 ? 250 : 500) - 1);
  expect(fetch).toHaveBeenCalledTimes(2);
  await vi.advanceTimersByTimeAsync(1);
  expect(fetch).toHaveBeenCalledTimes(3);
  stop();
});

it("keeps backoff when a slow fetch closes after 10000 ms without ready", async () => {
  vi.useFakeTimers();
  const fetch = vi.fn(async () => new Response(""));
  fetch
    .mockImplementationOnce(async () => new Response(""))
    .mockImplementationOnce(
      () => new Promise<Response>((resolve) => setTimeout(() => resolve(new Response("")), 10000)),
    );
  vi.stubGlobal("fetch", fetch);
  const stop = subscribe("firestore/watch", vi.fn(), vi.fn(), true);
  await vi.advanceTimersByTimeAsync(250 + 10000 + 500 - 1);
  expect(fetch).toHaveBeenCalledTimes(2);
  await vi.advanceTimersByTimeAsync(1);
  expect(fetch).toHaveBeenCalledTimes(3);
  stop();
});

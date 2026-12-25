import { onCleanup, onMount } from "solid-js";

/** Skip hidden tabs and slow ticks instead of queueing background requests. */
export function createLivePoll(refresh: () => Promise<void>) {
  onMount(() => {
    let busy = false;
    const timer = window.setInterval(async () => {
      if (document.hidden || busy) return;
      busy = true;
      try {
        await refresh();
      } finally {
        busy = false;
      }
    }, 5000);
    onCleanup(() => window.clearInterval(timer));
  });
}

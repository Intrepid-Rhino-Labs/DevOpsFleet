// Notices when fleet has been redeployed, so a long-open tab doesn't keep running old code
// (an old terminal page can't start sessions the current fleet-web accepts).
export const VERSION_URL = '/version.json';
export const CHECK_EVERY_MS = 5 * 60 * 1000;

export function watchVersion(onChange, { fetchImpl = (...a) => fetch(...a), every = CHECK_EVERY_MS } = {}) {
  let first = null;
  let stopped = false;
  async function check() {
    try {
      const res = await fetchImpl(VERSION_URL, { cache: 'no-store' });
      if (!res.ok) return;
      const { build } = await res.json();
      if (!build || stopped) return;
      if (first === null) first = build;
      else if (build !== first) onChange(build);
    } catch {}
  }
  const onVisible = () => { if (!document.hidden) check(); };
  check();
  const timer = setInterval(check, every);
  document.addEventListener('visibilitychange', onVisible);
  return () => {
    stopped = true;
    clearInterval(timer);
    document.removeEventListener('visibilitychange', onVisible);
  };
}

// Reload now if the tab is in the background, otherwise the next time it comes back. Calls
// `notify` while waiting so a page can offer its own Reload button.
export function reloadWhenAway(notify = () => {}) {
  let armed = false;
  return () => {
    if (document.hidden) return location.reload();
    notify();
    if (armed) return;
    armed = true;
    document.addEventListener('visibilitychange', () => { if (!document.hidden) location.reload(); });
  };
}

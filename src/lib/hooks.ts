import { useCallback, useEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';
import { NOT_MODIFIED } from './http';

export function runViewTransition(update: () => void, onDone?: () => void) {
  if (typeof document.startViewTransition !== 'function') {
    update();
    if (onDone) queueMicrotask(onDone);
    return;
  }
  const t = document.startViewTransition(() => flushSync(update));
  t.ready.catch(() => {});
  if (onDone) t.finished.then(onDone, () => {});
  else t.finished.catch(() => {});
}

/** Persistent localStorage preference synced across tabs. */
export function useStoredPref<T extends string>(key: string, valid: readonly T[], fallback: T) {
  const read = useCallback((): T => {
    try {
      const raw = localStorage.getItem(key);
      if (raw && (valid as readonly string[]).includes(raw)) return raw as T;
    } catch { /* ignore */ }
    return fallback;
  }, [key, valid, fallback]);

  const [pref, setPrefState] = useState<T>(read);

  useEffect(() => {
    const onStorage = (e: StorageEvent) => { if (e.key === key) setPrefState(read()); };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, [key, read]);

  const setPref = useCallback((next: T) => {
    setPrefState(next);
    try {
      if (next === fallback) localStorage.removeItem(key);
      else localStorage.setItem(key, next);
    } catch { /* ignore */ }
  }, [key, fallback]);

  return [pref, setPref] as const;
}

/** Poll an async source. Pauses while hidden, never overlaps, skips state updates on 304. */
export function usePoll<T>(fetcher: () => Promise<T | typeof NOT_MODIFIED>, intervalMs: number, enabled = true) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const [loading, setLoading] = useState(true);
  const inFlight = useRef<Promise<T | typeof NOT_MODIFIED> | null>(null);
  const genRef = useRef(0);
  const mounted = useRef(true);
  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;

  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  const runFetch = useCallback((force: boolean) => {
    if (!force && inFlight.current) return inFlight.current;
    const gen = ++genRef.current;
    const p = (async () => {
      try {
        const next = await fetcherRef.current();
        if (mounted.current && gen === genRef.current) {
          if (next !== NOT_MODIFIED) setData(next);
          setError(null);
        }
        return next;
      } catch (e) {
        if (mounted.current && gen === genRef.current) setError(e as Error);
        throw e;
      } finally {
        if (gen === genRef.current) {
          inFlight.current = null;
          if (mounted.current) setLoading(false);
        }
      }
    })();
    inFlight.current = p;
    return p;
  }, []);

  const refresh = useCallback(() => runFetch(true), [runFetch]);

  useEffect(() => {
    if (!enabled) return;
    runFetch(false).catch(() => {});
    const tick = () => { if (!document.hidden) runFetch(false).catch(() => {}); };
    const timer = window.setInterval(tick, intervalMs);
    document.addEventListener('visibilitychange', tick);
    return () => { window.clearInterval(timer); document.removeEventListener('visibilitychange', tick); };
  }, [enabled, intervalMs, runFetch]);

  return { data, error, loading, refresh, setData };
}

export type Route = 'overview' | 'traffic' | 'policy' | 'integrations' | 'vault' | 'rules' | 'settings';
const ROUTES: Route[] = ['overview', 'traffic', 'policy', 'integrations', 'vault', 'rules', 'settings'];

function parseHashRoute() {
  const [path, query = ''] = window.location.hash.replace(/^#\/?/, '').split('?');
  return { route: (ROUTES.includes(path as Route) ? path : 'overview') as Route, params: new URLSearchParams(query) };
}

export function useRoute() {
  const [state, setState] = useState(parseHashRoute);
  const routeRef = useRef(state.route);
  routeRef.current = state.route;

  useEffect(() => {
    const onHash = () => {
      const next = parseHashRoute();
      if (next.route === routeRef.current) { setState(next); return; }
      runViewTransition(() => setState(next), () => document.getElementById('view-title')?.focus({ preventScroll: true }));
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const navigate = useCallback((route: Route, params?: Record<string, string>) => {
    window.location.hash = `/${route}${params ? `?${new URLSearchParams(params).toString()}` : ''}`;
  }, []);

  return { ...state, navigate };
}

export function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = window.setTimeout(() => setV(value), ms);
    return () => window.clearTimeout(t);
  }, [value, ms]);
  return v;
}

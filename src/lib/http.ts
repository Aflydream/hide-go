import { getActiveLocale, translate } from './i18n';

export const NOT_MODIFIED = Symbol('NOT_MODIFIED');

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

/** Consume an injected bootstrap token from `window` and cache it in `sessionStorage`. */
export function takeBootstrapToken(windowProp: string, storageKey: string, allowDevQuery = false): string {
  const url = new URL(window.location.href);
  if (url.searchParams.has('bootstrap')) {
    url.searchParams.delete('bootstrap');
    window.history.replaceState(null, '', url.toString());
  }
  const win = window as unknown as Record<string, string | undefined>;
  const injected = win[windowProp];
  if (injected) {
    delete win[windowProp];
    try { sessionStorage.setItem(storageKey, injected); } catch { /* unavailable */ }
    return injected;
  }
  if (allowDevQuery && import.meta.env.DEV) {
    const fromQuery = url.searchParams.get('token');
    if (fromQuery) {
      try { sessionStorage.setItem(storageKey, fromQuery); } catch { /* unavailable */ }
      url.searchParams.delete('token');
      window.history.replaceState(null, '', url.toString());
      return fromQuery;
    }
  }
  try { return sessionStorage.getItem(storageKey) ?? ''; } catch { return ''; }
}

export function createJsonClient(token: string, tokenHeader: string) {
  const etags = new Map<string, string>();
  const etagGen = new Map<string, number>();

  async function rawFetch(path: string, init: RequestInit = {}, conditional = false): Promise<Response | typeof NOT_MODIFIED> {
    const headers = new Headers(init.headers);
    if (token) headers.set(tokenHeader, token);
    if (init.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
    const reqGen = conditional ? (etagGen.get(path) ?? 0) : 0;
    if (conditional) {
      const prev = etags.get(path);
      if (prev) headers.set('If-None-Match', prev);
    }
    let res: Response;
    try {
      res = await fetch(path, { ...init, headers, credentials: 'omit', cache: 'no-store' });
    } catch {
      throw new ApiError(0, translate(getActiveLocale(), 'api.unreachable'));
    }
    if (conditional && res.status === 304) return NOT_MODIFIED;
    if (!res.ok) {
      let message = `HTTP ${res.status}`;
      try {
        const body = await res.json();
        message = body.message ?? body.error ?? message;
      } catch { /* non-JSON body */ }
      if (res.status === 401) message = translate(getActiveLocale(), 'api.invalidToken');
      throw new ApiError(res.status, message);
    }
    if (conditional && (etagGen.get(path) ?? 0) === reqGen) {
      const next = res.headers.get('ETag');
      if (next) etags.set(path, next);
    }
    return res;
  }

  return {
    raw: (path: string, init?: RequestInit) => rawFetch(path, init, false) as Promise<Response>,
    request: async <T>(path: string, init?: RequestInit): Promise<T> => {
      const res = (await rawFetch(path, init, false)) as Response;
      return (res.status === 204 ? undefined : await res.json()) as T;
    },
    conditional: async <T>(path: string): Promise<T | typeof NOT_MODIFIED> => {
      const res = await rawFetch(path, {}, true);
      return res === NOT_MODIFIED ? NOT_MODIFIED : ((await res.json()) as T);
    },
    clearEtag: (path: string) => {
      etagGen.set(path, (etagGen.get(path) ?? 0) + 1);
      etags.delete(path);
    },
  };
}

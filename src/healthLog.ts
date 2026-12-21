// What e-sign providers did while the app ran, for the checks in
// `@absolutejs/esign/health`: sending agreements, signing sessions, status
// lookups, signed document downloads, webhook verification and linked account
// tokens.
//
// The log is per process and lives on `globalThis` under a registered symbol,
// so every bundled entry point shares one log. Only provider ids, method names
// and outcome kinds are kept: never a signer, document, agreement or token.

export type ESignHealthSeries =
  "connection" | "downloads" | "requests" | "signing" | "status" | "webhooks";

export type ESignFailureKind =
  | "busy"
  | "client"
  | "credentials"
  | "down"
  | "error"
  | "invalid"
  | "missing"
  | "rejected"
  | "signature"
  | "timeout";

export type ESignHealthEvent = {
  at: number;
  key: string;
  kind: ESignFailureKind | "success";
  ok: boolean;
};

export type ESignHealthCounts = { failed: number; ok: number };

type ESignHealthLog = {
  counts: Map<string, Map<number, ESignHealthCounts>>;
  lastSuccess: Map<string, number>;
  series: Map<ESignHealthSeries, ESignHealthEvent[]>;
};

const MINUTE = 60_000;
const RETENTION_MS = 60 * MINUTE;
const MAX_EVENTS = 500;
const MAX_KEYS = 1_000;
const SUCCESS_SPACING_MS = 1_000;
const STATE = Symbol.for("@absolutejs/esign/health-log");

const isLog = (value: unknown): value is ESignHealthLog =>
  value instanceof Object &&
  Reflect.get(value, "series") instanceof Map &&
  Reflect.get(value, "lastSuccess") instanceof Map;

const sharedLog = () => {
  const existing: unknown = Reflect.get(globalThis, STATE);
  if (isLog(existing)) return existing;
  const fresh: ESignHealthLog = {
    counts: new Map(),
    lastSuccess: new Map(),
    series: new Map(),
  };
  Reflect.set(globalThis, STATE, fresh);
  return fresh;
};

const log = sharedLog();

const capped = <Key>(entries: {
  size: number;
  delete: (key: Key) => boolean;
  keys: () => Iterable<Key>;
}) => {
  for (const key of entries.keys()) {
    if (entries.size <= MAX_KEYS) return;
    entries.delete(key);
  }
};

const count = (
  name: string,
  added: Partial<ESignHealthCounts>,
  when: number,
) => {
  let minutes = log.counts.get(name);
  if (!minutes) {
    minutes = new Map();
    log.counts.set(name, minutes);
    capped(log.counts);
  }
  const minute = Math.floor(when / MINUTE) * MINUTE;
  let counts = minutes.get(minute);
  if (!counts) {
    counts = { failed: 0, ok: 0 };
    minutes.set(minute, counts);
    for (const at of minutes.keys())
      if (at < when - RETENTION_MS) minutes.delete(at);
  }
  counts.failed += added.failed ?? 0;
  counts.ok += added.ok ?? 0;
};

const append = (series: ESignHealthSeries, event: ESignHealthEvent) => {
  const events = log.series.get(series) ?? [];
  events.push(event);
  if (events.length >= MAX_EVENTS * 2) events.splice(0, MAX_EVENTS);
  log.series.set(series, events);
};

/** Success events are spaced a second apart, but the first one after a failure
 *  is always kept: "in a row" must mean nothing worked in between. */
export const recordESignSuccess = (
  series: ESignHealthSeries,
  key: string,
  when = Date.now(),
) => {
  const name = `${series}:${key}`;
  count(name, { ok: 1 }, when);
  const last = log.lastSuccess.get(name);
  if (last !== undefined && when - last < SUCCESS_SPACING_MS) return;
  log.lastSuccess.set(name, when);
  capped(log.lastSuccess);
  append(series, { at: when, key, kind: "success", ok: true });
};

export const recordESignProblem = (
  series: ESignHealthSeries,
  key: string,
  kind: ESignFailureKind,
  when = Date.now(),
) => {
  const name = `${series}:${key}`;
  count(name, { failed: 1 }, when);
  log.lastSuccess.delete(name);
  append(series, { at: when, key, kind, ok: false });
};

const read = (value: unknown, name: string): unknown =>
  value instanceof Object ? Reflect.get(value, name) : undefined;

const MAX_CAUSES = 5;
const causesOf = (error: unknown) => {
  const chain: unknown[] = [];
  for (
    let link = error;
    link instanceof Object &&
    chain.length < MAX_CAUSES &&
    !chain.includes(link);
    link = read(link, "cause")
  )
    chain.push(link);
  return chain;
};

const kindOf = (error: unknown): ESignFailureKind | "refused" => {
  const name = read(error, "name");
  const code = read(error, "code");
  const status = Number(read(error, "httpStatus") ?? read(error, "status"));
  if (name === "ESignError") {
    // The caller's input, a document not signed yet, or a provider the app
    // never connected: esign working.
    if (
      code === "invalid_input" ||
      code === "not_completed" ||
      code === "unsupported"
    )
      return "refused";
    if (code === "unauthorized") return "credentials";
    if (code === "rate_limited") return "busy";
    if (code === "not_found") return "missing";
    if (code === "invalid_response") return "invalid";
    if (code === "provider_error")
      return status >= 400 && status < 500 ? "rejected" : "down";
  }
  const text = [name, code, read(error, "message")]
    .filter((part) => typeof part === "string")
    .join(" ");
  if (
    status === 401 ||
    status === 403 ||
    /unauthori[sz]ed|invalid_grant|forbidden/iu.test(text)
  )
    return "credentials";
  if (status === 429 || /rate.?limit|too many requests/iu.test(text))
    return "busy";
  if (/TimeoutError|ETIMEDOUT|timed? ?out/iu.test(text)) return "timeout";
  if (
    (status >= 500 && status < 600) ||
    /ECONNREFUSED|ECONNRESET|ENOTFOUND|EAI_AGAIN|EPIPE|fetch failed|unable to connect/iu.test(
      text,
    )
  )
    return "down";
  if (status >= 400 && status < 500) return "rejected";
  return "error";
};

/** The first cause that says more than "it failed". */
export const eSignFailureKind = (
  error: unknown,
): ESignFailureKind | "refused" =>
  causesOf(error)
    .map(kindOf)
    .find((kind) => kind !== "error") ?? "error";

/** A refusal is esign working. */
export const recordESignFailure = (
  series: ESignHealthSeries,
  key: string,
  error: unknown,
) => {
  const kind = eSignFailureKind(error);
  if (kind === "refused") recordESignSuccess(series, key);
  else recordESignProblem(series, key, kind);
};

/** Run something and record how it went. */
export const watchESign = async <Result>(
  series: ESignHealthSeries,
  key: string,
  run: () => Promise<Result> | Result,
): Promise<Result> => {
  try {
    const result = await run();
    recordESignSuccess(series, key);
    return result;
  } catch (error) {
    recordESignFailure(series, key, error);
    throw error;
  }
};

export const eSignCounts = (
  series: ESignHealthSeries,
  key: string,
  since: number,
) => {
  const total: ESignHealthCounts = { failed: 0, ok: 0 };
  for (const [minute, counts] of log.counts.get(`${series}:${key}`) ?? []) {
    if (minute + MINUTE <= since) continue;
    total.failed += counts.failed;
    total.ok += counts.ok;
  }
  return total;
};

export const eSignHealthEvents = (series: ESignHealthSeries) => {
  const oldest = Date.now() - RETENTION_MS;
  return (log.series.get(series) ?? []).filter((event) => event.at >= oldest);
};

/** Forget everything recorded, for tests. */
export const clearESignHealthLog = () => {
  log.counts.clear();
  log.lastSuccess.clear();
  log.series.clear();
};

const WATCHED = Symbol.for("@absolutejs/esign/watched");

const SERIES: Record<string, ESignHealthSeries> = {
  cancelRequest: "requests",
  createRequest: "requests",
  createSigningSession: "signing",
  downloadCompleted: "downloads",
  getRequest: "status",
};

const isThenable = (value: unknown): value is PromiseLike<unknown> =>
  value instanceof Object && typeof Reflect.get(value, "then") === "function";

/**
 * Record every call to an e-sign provider, keyed by its id and the method.
 * Methods run on the provider itself, so private fields keep working; wrapping
 * twice records once. A webhook that doesn't verify is recorded as a
 * signature failure.
 */
export const watchESignProvider = <Provider extends { readonly id: string }>(
  provider: Provider,
): Provider => {
  if (Reflect.get(provider, WATCHED) === true) return provider;
  return new Proxy(provider, {
    get: (target, property) => {
      if (property === WATCHED) return true;
      const value: unknown = Reflect.get(target, property, target);
      if (typeof value !== "function" || typeof property !== "string")
        return value;
      const key = `${target.id}:${property}`;
      if (property === "verifyWebhook")
        return (...args: unknown[]) => {
          let event: unknown;
          try {
            event = Reflect.apply(value, target, args);
          } catch (error) {
            recordESignProblem("webhooks", key, "signature");
            throw error;
          }
          if (event === null) recordESignProblem("webhooks", key, "signature");
          else recordESignSuccess("webhooks", key);
          return event;
        };
      const series = SERIES[property];
      if (!series) return value.bind(target);
      return (...args: unknown[]) => {
        let result: unknown;
        try {
          result = Reflect.apply(value, target, args);
        } catch (error) {
          recordESignFailure(series, key, error);
          throw error;
        }
        if (!isThenable(result)) {
          recordESignSuccess(series, key);
          return result;
        }
        return Promise.resolve(result).then(
          (resolved) => {
            recordESignSuccess(series, key);
            return resolved;
          },
          (error: unknown) => {
            recordESignFailure(series, key, error);
            throw error;
          },
        );
      };
    },
  });
};

/* The token endpoint logs in with the app's client ID and secret, so a refused
 * login there is the app's configuration; a refused grant (an expired or used
 * code or refresh token) is one person's. */
const oauthKind = (error: unknown): ESignFailureKind | "refused" => {
  const kind = eSignFailureKind(error);
  if (kind === "credentials") return "client";
  if (kind === "rejected" || kind === "missing") return "credentials";
  return kind;
};

const TOKEN_METHODS = new Set(["exchangeCode", "refresh"]);

/**
 * Record a provider's account-connection helper (`exchangeCode`, `refresh`,
 * `accounts`) under linked accounts, keyed by the provider id and method.
 * Building the sign-in link makes no request and isn't recorded.
 */
export const watchESignOAuth = <Helper extends object>(
  providerId: string,
  helper: Helper,
): Helper => {
  if (Reflect.get(helper, WATCHED) === true) return helper;
  return new Proxy(helper, {
    get: (target, property) => {
      if (property === WATCHED) return true;
      const value: unknown = Reflect.get(target, property, target);
      if (
        typeof value !== "function" ||
        typeof property !== "string" ||
        property === "authorizationUrl"
      )
        return typeof value === "function" ? value.bind(target) : value;
      const key = `${providerId}:oauth.${property}`;
      const fail = (error: unknown) => {
        const kind = TOKEN_METHODS.has(property)
          ? oauthKind(error)
          : eSignFailureKind(error);
        if (kind === "refused") recordESignSuccess("connection", key);
        else recordESignProblem("connection", key, kind);
      };
      return async (...args: unknown[]) => {
        try {
          const result: unknown = await Reflect.apply(value, target, args);
          recordESignSuccess("connection", key);
          return result;
        } catch (error) {
          fail(error);
          throw error;
        }
      };
    },
  });
};

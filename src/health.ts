/**
 * `@absolutejs/esign/health` — the health checks of e-signing, for
 * `@absolutejs/health`. Each check is described, so a status page can import
 * it. All of them are for the team.
 *
 *   const checker = createHealthChecker({ checks: createESignHealthChecks() });
 *
 * Nothing to wire for providers esign hands out (`resolveESignProvider`,
 * `linkedESignProvider`, `reconcileSignatureRequest`) or that the provider
 * packages build; wrap any other with `watchESignProvider`. The caller's input,
 * a document not signed yet or a provider never connected is esign working.
 * Each person links their own provider account, so a refused token warns
 * rather than fails. No message holds a signer, document, agreement or token.
 */
import type {
  CheckResult,
  HealthCheckDefinition,
  HealthDescription,
  HealthStatus,
} from "@absolutejs/health";
import {
  eSignCounts,
  eSignHealthEvents,
  type ESignFailureKind,
  type ESignHealthEvent,
  type ESignHealthSeries,
} from "./healthLog";

export {
  clearESignHealthLog,
  watchESignOAuth,
  watchESignProvider,
  type ESignHealthEvent,
} from "./healthLog";

export type ESignHealthCheckName =
  | "esign_requests"
  | "esign_signing"
  | "esign_status"
  | "esign_downloads"
  | "esign_webhooks"
  | "esign_connection";

export type ESignHealthOptions = {
  /** Suggested status page heading, for checks you make public. */
  group?: string;
  /** The window failures are counted over. Default 15 min. */
  windowMs?: number;
  /** Failures in a row, with no success between, that fail a check. Default 3. */
  failAfter?: number;
  /** After the checks are created, how long a failing check passes (with
   *  `observed.wouldBe`). Default 2 min. */
  graceMs?: number;
  /** Leave out checks for parts the app doesn't use. */
  exclude?: readonly ESignHealthCheckName[];
  /** Per check: change its title, impact, audience, group or summary. */
  describe?: Partial<Record<ESignHealthCheckName, Partial<HealthDescription>>>;
  /** Clock, for tests. */
  now?: () => number;
};

const SOURCE = "@absolutejs/esign";
const MINUTE = 60_000;
const DEFAULT_WINDOW_MS = 15 * MINUTE;
const DEFAULT_GRACE_MS = 2 * MINUTE;
const DEFAULT_FAIL_AFTER = 3;
/* Half of them failing is broken, even when others get through. */
const BROKEN_SHARE = 0.5;
const ATTEMPTS_TO_JUDGE = 5;

/* A person's refused token is their own connection; the app's refused client
 * ID and secret stops everyone connecting, so one is enough. */
const LASTING: readonly ESignHealthEvent["kind"][] = ["client"];
const REASONS: Partial<Record<ESignFailureKind, string>> = {
  busy: ": the provider is rate limiting",
  client:
    ": the provider refuses the app's client ID and secret, so nobody can connect an account",
  credentials:
    ": the provider refuses the account's token (one person's connection, or the app's)",
  down: ": the provider can't be reached",
  invalid: ": the provider's answers don't match the saved agreements",
  missing: ": the provider doesn't know the agreements",
  rejected: ": the provider refuses the request",
  signature: ": signatures don't match (is the stored webhook secret current?)",
  timeout: ": the provider doesn't answer in time",
};

const verdict = (
  status: HealthStatus,
  message: string,
  observed?: Record<string, unknown>,
): CheckResult => ({ message, status, ...(observed && { observed }) });

/* Refused tokens alone are one person's connection: warn, don't fail. */
const perAccount = (events: readonly ESignHealthEvent[]): HealthStatus =>
  events.length > 0 && events.every((event) => event.kind === "credentials")
    ? "warn"
    : "fail";

const failuresInRow = (events: readonly ESignHealthEvent[]) =>
  events.slice(events.findLastIndex((event) => event.ok) + 1);

const plural = (count: number, one: string, many: string) =>
  `${count} ${count === 1 ? one : many}`;
const times = (count: number) => plural(count, "time", "times");

const reason = (events: readonly ESignHealthEvent[]) => {
  const [first] = events;
  return first &&
    first.kind !== "success" &&
    events.every((event) => event.kind === first.kind)
    ? (REASONS[first.kind] ?? "")
    : "";
};

export const createESignHealthChecks = (options: ESignHealthOptions = {}) => {
  const now = options.now ?? Date.now;
  const createdAt = now();
  const windowMs = options.windowMs ?? DEFAULT_WINDOW_MS;
  const failAfter = options.failAfter ?? DEFAULT_FAIL_AFTER;
  const graceMs = options.graceMs ?? DEFAULT_GRACE_MS;
  const excluded = new Set(options.exclude ?? []);
  const inWindow = `in the last ${Math.round(windowMs / MINUTE)} min`;

  const graced = (result: CheckResult): CheckResult =>
    result.status !== "pass" && now() - createdAt < graceMs
      ? verdict("pass", `Starting: ${result.message}`, {
          ...result.observed,
          wouldBe: result.status,
        })
      : result;

  const checks: HealthCheckDefinition[] = [];
  const add = (
    name: ESignHealthCheckName,
    description: Omit<HealthDescription, "impact"> &
      Partial<Pick<HealthDescription, "impact">>,
    check: () => CheckResult | Promise<CheckResult>,
  ) => {
    if (excluded.has(name)) return;
    const audience =
      options.describe?.[name]?.audience ?? description.audience ?? "team";
    checks.push({
      check: async () => graced(await check()),
      describe: {
        impact: "degraded",
        ...(options.group && audience === "public" && { group: options.group }),
        ...description,
        ...options.describe?.[name],
        audience,
        source: SOURCE,
      },
      kind: "readiness",
      name,
    });
  };

  /* Each part is judged by itself, so one that always fails can't hide behind
   * the others. */
  const judge = (
    series: ESignHealthSeries,
    words: { failed: string; working: string },
    settings: { quiet?: ESignFailureKind; share?: number } = {},
  ) => {
    const since = now() - windowMs;
    const tolerated = settings.share ?? 0;
    const events = eSignHealthEvents(series).filter(
      (event) => event.at >= since,
    );
    const byPart = Map.groupBy(events, (event) => event.key);
    const parts = [...byPart].map(([key, own]) => {
      const counts = eSignCounts(series, key, since);
      return {
        counts,
        failures: own.filter((event) => !event.ok),
        key,
        row: failuresInRow(own),
        share: counts.failed / Math.max(1, counts.failed + counts.ok),
      };
    });
    const worst = parts.toSorted((a, b) => b.row.length - a.row.length);
    const observed = {
      failing: parts
        .filter((part) => part.failures.length > 0)
        .map((part) => part.key),
      failures: parts.reduce((sum, part) => sum + part.counts.failed, 0),
      failuresInRow: worst[0]?.row.length ?? 0,
      successes: parts.reduce((sum, part) => sum + part.counts.ok, 0),
      windowMs,
    };
    const stays = worst.find(({ row }) => {
      const last = row.at(-1);
      return last !== undefined && LASTING.includes(last.kind);
    });
    if (stays)
      return verdict(
        "fail",
        `${words.failed}${reason(stays.row.slice(-1))}`,
        observed,
      );
    const [longest] = worst;
    if (longest && longest.row.length >= failAfter)
      return verdict(
        perAccount(longest.row),
        `${words.failed} ${times(longest.row.length)} in a row${reason(longest.row)}`,
        observed,
      );
    const message = (part: (typeof parts)[number]) =>
      `${words.failed} ${times(part.counts.failed)} ${inWindow}${reason(part.failures)}`;
    const broken = parts.find(
      ({ counts, share }) =>
        counts.failed + counts.ok >= ATTEMPTS_TO_JUDGE && share >= BROKEN_SHARE,
    );
    if (broken)
      return verdict(perAccount(broken.failures), message(broken), observed);
    // A quiet kind only counts in a row or as a broken share: anyone can
    // send one forged request.
    const some = parts.find(
      ({ failures, share }) =>
        failures.some((event) => event.kind !== settings.quiet) &&
        share >= tolerated,
    );
    if (some) return verdict("warn", message(some), observed);
    return verdict("pass", words.working, observed);
  };

  add(
    "esign_requests",
    {
      impact: "partial_outage",
      summary:
        "Agreements can't be sent for signature or cancelled at the e-sign provider. Input the provider refuses to take is the caller's, and doesn't count.",
      title: "Sending agreements",
    },
    () =>
      judge("requests", {
        failed: "Sending or cancelling an agreement failed",
        working: "Agreements are sent",
      }),
  );

  add(
    "esign_signing",
    {
      impact: "partial_outage",
      summary: "Signing sessions can't be opened, so signers can't sign.",
      title: "Signing",
    },
    () =>
      judge("signing", {
        failed: "Opening a signing session failed",
        working: "Signing sessions open",
      }),
  );

  add(
    "esign_status",
    {
      summary:
        "Agreement status can't be read from the provider, or its answers don't match the saved agreements, so signed agreements aren't noticed.",
      title: "Agreement status",
    },
    () =>
      judge("status", {
        failed: "Reading an agreement's status failed",
        working: "Agreement status is read",
      }),
  );

  add(
    "esign_downloads",
    {
      summary:
        "Signed documents or their audit trails can't be downloaded. A document not signed yet doesn't count.",
      title: "Signed documents",
    },
    () =>
      judge("downloads", {
        failed: "Downloading a signed document failed",
        working: "Signed documents download",
      }),
  );

  add(
    "esign_webhooks",
    {
      summary:
        "Provider callbacks stop verifying, usually because the stored webhook secret is out of date, so agreements are only noticed when status is read. One forged request doesn't count.",
      title: "Provider callbacks",
    },
    () =>
      judge(
        "webhooks",
        {
          failed: "Verifying a provider callback failed",
          working: "Provider callbacks verify",
        },
        { quiet: "signature" },
      ),
  );

  add(
    "esign_connection",
    {
      summary:
        "Linked provider accounts can't be connected, resolved or refreshed. The provider refusing the app's client ID and secret fails at once, since nobody can connect. A person who never connected doesn't count; one whose token or grant is refused warns.",
      title: "Linked accounts",
    },
    () =>
      judge("connection", {
        failed: "Connecting or refreshing a linked e-sign account failed",
        working: "Linked accounts are reached",
      }),
  );

  return checks;
};

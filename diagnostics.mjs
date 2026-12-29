// Never evaluate a provider, read PDF bytes or repeat signer and account values.
const from = "@absolutejs/esign";
const methods = [
  "createRequest",
  "createSigningSession",
  "getRequest",
  "downloadCompleted",
  "cancelRequest",
  "verifyWebhook",
];
const targets = [
  { from, name: "resolveESignProvider", methods },
  ...[
    "validateRequest",
    "validateReturnUrl",
    "providerToken",
    "requestProvider",
    "linkedESignProvider",
    "reconcileSignatureRequest",
  ].map((name) => ({ name, from })),
  ...[from, from + "/health"].flatMap((path) =>
    ["watchESignProvider", "watchESignOAuth"].map((name) => ({
      from: path,
      name,
    })),
  ),
  { from: from + "/health", name: "createESignHealthChecks" },
];
function inspectEsign(r, { absent, unknown }) {
  const { get, call, pending, warnings, errors, prod } = r;
  const text = (v) => typeof v === "string" && v.trim().length > 0;
  function check(v, key, valid = text, optional = false) {
    if (v === unknown) pending.add(key);
    else if (!(optional && v === absent) && !valid(v))
      errors.add("Check " + key);
  }
  const arg = (i, ...args) => check(call.argumentLiteral(i), ...args);
  function url(v, key, local = false) {
    check(v, key);
    if (!text(v)) return;
    try {
      const u = new URL(v);
      if (u.username || u.password) throw Error();
      if (u.protocol !== "https:") {
        if (
          !(
            local &&
            u.protocol === "http:" &&
            ["localhost", "127.0.0.1"].includes(u.hostname)
          )
        )
          throw Error();
        if (prod) warnings.add("Use a deployed HTTPS " + key);
      }
    } catch {
      errors.add("Provide a credential-free HTTPS " + key);
    }
  }
  function list(key, min, max) {
    const items = call.members(key, "list");
    if (!items) {
      if (get(key) === unknown && !call.objectLiteral(key)) pending.add(key);
      else errors.add("Provide an array for " + key);
    } else if (items.length < min || items.length > max)
      errors.add("Check the number of entries in " + key);
    return items;
  }
  function request() {
    check(get("reference"), "reference", (v) => text(v) && v.length <= 64);
    check(get("title"), "title", (v) => text(v) && v.length <= 100);
    url(get("returnUrl"), "returnUrl", true);
    if (get("webhookUrl") !== absent) url(get("webhookUrl"), "webhookUrl");
    const docs = list("documents", 1, 10),
      signers = list("signers", 1, 20),
      fields = list("fields", 1, Infinity);
    function collect(items, key) {
      const ids = new Set();
      for (const item of items ?? []) {
        const id = item.literal("id");
        check(
          id,
          key + ".id",
          (v) => text(v) && /^[A-Za-z0-9_-]{1,64}$/u.test(v),
        );
        check(item.literal("name"), key + ".name");
        if (text(id)) {
          if (ids.has(id)) errors.add("Use unique IDs in " + key);
          ids.add(id);
        }
      }
      return ids;
    }
    const documents = collect(docs, "documents"),
      people = collect(signers, "signers"),
      emails = new Set();
    for (const item of docs ?? []) {
      const bytes = item.literal("bytes");
      if (bytes === unknown) pending.add("PDF contents and size");
      else errors.add("Supply PDF bytes for each document");
    }
    for (const item of signers ?? []) {
      const email = item.literal("email");
      check(
        email,
        "signer email",
        (v) => text(v) && /^[^\s@]+@[^\s@]+\.[^\s@]+$/u.test(v),
      );
      if (text(email)) {
        const value = email.trim().toLowerCase();
        if (emails.has(value)) errors.add("Use distinct signer addresses");
        emails.add(value);
      }
      check(
        item.literal("order"),
        "signer order",
        (v) => Number.isSafeInteger(v) && v >= 1,
        true,
      );
    }
    const covered = new Set();
    for (const field of fields ?? []) {
      for (const [key, items, ids] of [
        ["documentId", docs, documents],
        ["signerId", signers, people],
      ]) {
        const id = field.literal(key);
        check(id, key);
        if (text(id) && items && items.length === ids.size && !ids.has(id))
          errors.add("Match " + key + " to this request");
        if (key === "signerId") covered.add(id);
      }
      check(
        field.literal("page"),
        "page",
        (v) => Number.isSafeInteger(v) && v > 0,
      );
      for (const key of ["x", "y", "width", "height"])
        check(
          field.literal(key),
          key,
          (v) =>
            Number.isFinite(v) && (["x", "y"].includes(key) ? v >= 0 : v > 0),
        );
    }
    if (
      fields &&
      !covered.has(unknown) &&
      [...people].some((id) => !covered.has(id))
    )
      errors.add("Place a field for every signer");
  }
  if (call.method) {
    switch (call.method) {
      case "createRequest":
        request();
        break;
      case "createSigningSession":
        r.text("requestId");
        r.text("signerId");
        url(get("returnUrl"), "returnUrl", true);
        break;
      case "getRequest":
        arg(0, "request ID");
        break;
      case "cancelRequest":
        arg(0, "request ID");
        arg(1, "reason");
        break;
      case "downloadCompleted":
        arg(0, "request ID");
        arg(1, "artifact", (v) => v === "document" || v === "audit", true);
        break;
      case "verifyWebhook":
        arg(0, "raw body");
        if (call.argumentLiteral(1) !== unknown)
          errors.add("Pass the original Headers");
        break;
    }
    return;
  }
  switch (call.name) {
    case "validateRequest":
      request();
      break;
    case "validateReturnUrl":
      url(call.argumentLiteral(0), "returnUrl", true);
      break;
    case "createESignHealthChecks": {
      r.optionalText("group");
      r.limit("windowMs");
      r.limit("failAfter");
      r.limit("graceMs", 0);
      r.callback("now", true);
      const names = [
        "esign_requests",
        "esign_signing",
        "esign_status",
        "esign_downloads",
        "esign_webhooks",
        "esign_connection",
      ];
      if (get("exclude") !== absent) {
        const omitted =
          list("exclude", 0, Infinity)?.map((item) => item.literal("$self")) ??
          [];
        for (const value of omitted)
          check(value, "exclude", (v) => names.includes(v));
        if (names.every((n) => omitted.includes(n)))
          warnings.add("All e-sign health checks are excluded");
      }
      break;
    }
    case "providerToken":
      if (call.argumentCallback(0) !== true) {
        arg(0, "token source");
        if (prod && text(call.argumentLiteral(0)))
          warnings.add("Load provider credentials dynamically");
      }
      break;
    case "requestProvider": {
      arg(0, "provider");
      url(call.argumentLiteral(1), "provider URL");
      if (call.argumentLiteral(2) !== unknown)
        errors.add("Provide request options");
      check(
        call.argumentLiteral(3, "timeoutMs"),
        "timeoutMs",
        (v) => Number.isSafeInteger(v) && v >= 0,
        true,
      );
      check(
        call.argumentField(3, "fetch")?.callback,
        "fetch",
        (v) => v === true,
        true,
      );
      break;
    }
    case "resolveESignProvider": {
      const providers = list("$self", 1, Infinity);
      const id = call.argumentLiteral(1);
      check(id, "provider ID");
      const ids = providers?.map((p) => p.literal("id")) ?? [];
      for (const v of ids) check(v, "registered provider ID");
      if (providers && !ids.includes(unknown) && text(id) && !ids.includes(id))
        errors.add("Select a registered provider ID");
      if (new Set(ids.filter(text)).size < ids.filter(text).length)
        warnings.add("The first provider with a duplicate ID wins");
      break;
    }
    case "reconcileSignatureRequest":
      r.text("id");
      r.callback("getRequest");
      arg(1, "saved request ID");
      if (call.argumentLiteral(2) === absent)
        warnings.add("Compare the saved agreement reference");
      else arg(2, "saved reference");
      break;
    case "linkedESignProvider":
      r.callback("resolveCredential");
      r.callback("getAccessToken");
      for (const k of ["ownerRef", "provider", "bindingId"])
        check(call.argumentLiteral(1, k), k, text, k === "bindingId");
      check(call.argumentCallback(2), "provider factory", (v) => v === true);
      if (prod && get("mode") === "synthetic")
        warnings.add("Use a durable scoped resolver in production");
      break;
    case "watchESignProvider":
      r.text("id");
      break;
    case "watchESignOAuth":
      arg(0, "provider ID");
      if (call.argumentLiteral(1) !== unknown)
        errors.add("Provide the OAuth helper");
      break;
  }
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "esign diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspectEsign);
  },
};

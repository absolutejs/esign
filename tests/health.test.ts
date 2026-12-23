import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  ESignError,
  linkedESignProvider,
  reconcileSignatureRequest,
  requestProvider,
  resolveESignProvider,
  type ESignProvider,
  type SignatureRequest,
} from "../src";
import {
  clearESignHealthLog,
  createESignHealthChecks,
  watchESignOAuth,
  watchESignProvider,
  type ESignHealthCheckName,
} from "../src/health";

beforeEach(() => clearESignHealthLog());
afterEach(() => clearESignHealthLog());

const run = async (name: ESignHealthCheckName) => {
  const check = createESignHealthChecks({ graceMs: 0 }).find(
    (entry) => entry.name === name,
  );
  if (!check) throw new Error(`no check ${name}`);
  return check.check();
};

/** A provider whose HTTP calls answer with `status`, through esign's helper. */
const provider = (status: () => number, id = "docusign"): ESignProvider => {
  const call = (path: string) =>
    requestProvider(
      id,
      `https://provider.test/${path}`,
      { method: "POST" },
      {
        fetch: (async () => new Response("{}", { status: status() })) as never,
      },
    );
  const agreement = (requestId: string): SignatureRequest => ({
    id: requestId,
    provider: id,
    reference: "ref",
    signers: [],
    status: "pending",
  });
  return {
    cancelRequest: async () => {
      await call("cancel");
    },
    capabilities: {
      cancellation: true,
      embeddedSigning: true,
      orderedSigning: true,
      separateAuditDownload: false,
    },
    createRequest: async () => {
      await call("create");
      return agreement("req_1");
    },
    createSigningSession: async () => {
      await call("session");
      return { mode: "redirect", url: "https://sign.test" };
    },
    downloadCompleted: async () => {
      throw new ESignError(id, "not_completed", "Not signed yet.");
    },
    getRequest: async (requestId) => {
      await call("get");
      return agreement(requestId);
    },
    id,
    verifyWebhook: (body) =>
      body === "signed"
        ? { id: "evt", occurredAt: "now", requestId: "req_1", type: "done" }
        : null,
    webhookAcknowledgement: "ok",
  };
};

const sign = (esign: ESignProvider) =>
  esign.createRequest({
    documents: [],
    fields: [],
    reference: "ref",
    returnUrl: "https://app.test",
    signers: [],
    title: "Agreement",
  });

describe("e-sign health", () => {
  test("quiet is never broken: with nothing recorded, every check passes", async () => {
    const checks = createESignHealthChecks({ graceMs: 0 });
    expect(checks).toHaveLength(6);
    for (const check of checks) {
      expect((await check.check()).status).toBe("pass");
      expect(check.describe?.source).toBe("@absolutejs/esign");
    }
  });

  test("a provider that can't be reached fails three in a row", async () => {
    const esign = resolveESignProvider([provider(() => 503)], "docusign");
    for (let index = 0; index < 3; index += 1)
      await expect(sign(esign)).rejects.toThrow("docusign request failed");
    const result = await run("esign_requests");
    expect(result.status).toBe("fail");
    expect(result.message).toBe(
      "Sending or cancelling an agreement failed 3 times in a row: the provider can't be reached",
    );
    expect(result.observed?.failing).toEqual(["docusign:createRequest"]);
  });

  test("a refused token is one person's connection: it warns, never fails", async () => {
    const esign = resolveESignProvider([provider(() => 401)], "docusign");
    for (let index = 0; index < 5; index += 1)
      await expect(
        esign.createSigningSession({
          requestId: "req_1",
          returnUrl: "https://app.test",
          signerId: "s",
        }),
      ).rejects.toThrow();
    const result = await run("esign_signing");
    expect(result.status).toBe("warn");
    expect(result.message).toContain("refuses the account's token");
  });

  test("a document not signed yet is esign working", async () => {
    const esign = resolveESignProvider([provider(() => 200)], "docusign");
    await expect(esign.downloadCompleted("req_1")).rejects.toThrow(
      "Not signed yet",
    );
    const result = await run("esign_downloads");
    expect(result.status).toBe("pass");
    expect(result.observed?.successes).toBe(1);
  });

  test("an answer that doesn't match the saved agreement warns on status", async () => {
    const esign = provider(() => 200);
    await reconcileSignatureRequest(esign, "req_1", "ref");
    await expect(
      reconcileSignatureRequest(esign, "req_1", "another"),
    ).rejects.toThrow("does not match");
    const result = await run("esign_status");
    expect(result.status).toBe("warn");
    expect(result.message).toBe(
      "Reading an agreement's status failed 1 time in the last 15 min: the provider's answers don't match the saved agreements",
    );
  });

  test("callbacks that stop verifying fail three in a row; one forged doesn't count", async () => {
    const esign = watchESignProvider(provider(() => 200));
    const headers = new Headers();
    expect(esign.verifyWebhook("signed", headers)).not.toBeNull();
    expect(esign.verifyWebhook("forged", headers)).toBeNull();
    expect((await run("esign_webhooks")).status).toBe("pass");
    esign.verifyWebhook("forged", headers);
    esign.verifyWebhook("forged", headers);
    const result = await run("esign_webhooks");
    expect(result.status).toBe("fail");
    expect(result.message).toBe(
      "Verifying a provider callback failed 3 times in a row: signatures don't match (is the stored webhook secret current?)",
    );
  });

  test("linked accounts: no connection doesn't count, a failing token refresh does", async () => {
    const credential = {
      connectorProvider: "docusign",
      ownerRef: "owner",
    };
    const resolver = (connected: boolean) =>
      ({
        mode: "synthetic" as const,
        getAccessToken: async () => {
          throw Object.assign(new Error("invalid_grant"), { status: 400 });
        },
        resolveCredential: async () => (connected ? credential : null),
      }) as never;
    const input = { ownerRef: "owner", provider: "docusign" };
    await expect(
      linkedESignProvider(resolver(false), input, () => provider(() => 200)),
    ).rejects.toThrow("Connect your e-sign provider account first");
    expect((await run("esign_connection")).status).toBe("pass");
    const esign = await linkedESignProvider(
      resolver(true),
      input,
      (_credential, token) => {
        const base = provider(() => 200);
        return {
          ...base,
          createRequest: async (request) => {
            if (typeof token === "function") await token();
            return base.createRequest(request);
          },
        };
      },
    );
    await expect(sign(esign)).rejects.toThrow("invalid_grant");
    const connection = await run("esign_connection");
    expect(connection.status).toBe("warn");
    expect(connection.message).toContain("refuses the account's token");
    expect(connection.observed?.failing).toEqual(["docusign:token"]);
  });

  test("connecting: the app's refused client secret fails at once, a person's refused grant warns", async () => {
    const answering = (status: number) =>
      watchESignOAuth("docusign", {
        accounts: () =>
          requestProvider(
            "docusign",
            "https://account.test/userinfo",
            {},
            {
              fetch: (async () => new Response("{}", { status })) as never,
            },
          ),
        authorizationUrl: () => "https://account.test/oauth/auth",
        exchangeCode: () =>
          requestProvider(
            "docusign",
            "https://account.test/token",
            {},
            {
              fetch: (async () => new Response("{}", { status })) as never,
            },
          ),
        refresh: () =>
          requestProvider(
            "docusign",
            "https://account.test/token",
            {},
            {
              fetch: (async () => new Response("{}", { status })) as never,
            },
          ),
      });
    // An expired refresh token: one person's connection.
    await expect(answering(400).refresh("expired")).rejects.toThrow();
    const grant = await run("esign_connection");
    expect(grant.status).toBe("warn");
    expect(grant.observed?.failing).toEqual(["docusign:oauth.refresh"]);
    clearESignHealthLog();
    // The same refusal on a person's own token for userinfo warns too.
    await expect(answering(401).accounts("token")).rejects.toThrow();
    expect((await run("esign_connection")).status).toBe("warn");
    clearESignHealthLog();
    // The token endpoint refusing the app's client ID and secret: nobody can
    // connect, so once is enough.
    expect(answering(401).authorizationUrl()).toContain("oauth");
    await expect(answering(401).exchangeCode()).rejects.toThrow();
    const client = await run("esign_connection");
    expect(client.status).toBe("fail");
    expect(client.message).toBe(
      "Connecting or refreshing a linked e-sign account failed: the provider refuses the app's client ID and secret, so nobody can connect an account",
    );
  });

  test("wrapping twice records once", async () => {
    const esign = watchESignProvider(watchESignProvider(provider(() => 200)));
    await sign(esign);
    expect((await run("esign_requests")).observed?.successes).toBe(1);
  });

  test("checks can be left out and described differently", () => {
    const checks = createESignHealthChecks({
      describe: { esign_signing: { audience: "public" } },
      exclude: ["esign_connection"],
      group: "Contracts",
    });
    expect(checks.map((check) => check.name)).not.toContain("esign_connection");
    expect(
      checks.find((check) => check.name === "esign_signing")?.describe,
    ).toMatchObject({ audience: "public", group: "Contracts" });
  });
});

import { expect, test } from "bun:test";
import {
  linkedESignProvider,
  requestProvider,
  reconcileSignatureRequest,
  type ESignProvider,
} from "../src";
const input = { ownerRef: "owner", provider: "sample", bindingId: "selected" };
const resolver = (bindingId: string) =>
  ({
    mode: "synthetic",
    resolveCredential: async () => ({
      ownerRef: "owner",
      connectorProvider: "sample",
      bindingId,
    }),
  }) as never;
test("a requested binding must match before provider construction", async () => {
  let made = false;
  await expect(
    linkedESignProvider(resolver("other"), input, () => {
      made = true;
      return { id: "sample" } as ESignProvider;
    }),
  ).rejects.toMatchObject({ code: "unauthorized" });
  expect(made).toBe(false);
});
test("a linked factory cannot switch provider IDs", async () => {
  await expect(
    linkedESignProvider(
      resolver("selected"),
      input,
      () => ({ id: "another" }) as ESignProvider,
    ),
  ).rejects.toMatchObject({ code: "invalid_response" });
});
test("a supplied empty reference never disables reconciliation", async () => {
  const p = {
    id: "sample",
    getRequest: async () => ({
      provider: "sample",
      id: "req",
      reference: "other",
      status: "completed",
      signers: [],
    }),
  } as unknown as ESignProvider;
  await expect(reconcileSignatureRequest(p, "req", "")).rejects.toMatchObject({
    code: "invalid_response",
  });
});
test("adding a caller signal retains the provider deadline without retrying", async () => {
  const controller = new AbortController();
  let calls = 0;
  const timeout = setTimeout(
    () => controller.abort(new Error("caller deadline")),
    400,
  );
  try {
    await expect(
      requestProvider(
        "sample",
        "https://fixture.test",
        { method: "POST", signal: controller.signal },
        {
          timeoutMs: 5,
          fetch: async (_url, init) => {
            calls++;
            return new Promise<Response>((_, reject) =>
              init!.signal!.addEventListener(
                "abort",
                () => reject(init!.signal!.reason),
                { once: true },
              ),
            );
          },
        },
      ),
    ).rejects.toMatchObject({ name: "TimeoutError" });
    expect(calls).toBe(1);
  } finally {
    clearTimeout(timeout);
  }
});
test("pre-cancellation avoids submitting a request", async () => {
  const c = new AbortController();
  c.abort(new Error("cancelled"));
  let calls = 0;
  await expect(
    requestProvider(
      "sample",
      "https://fixture.test",
      { signal: c.signal },
      {
        fetch: async () => {
          calls++;
          return new Response();
        },
      },
    ),
  ).rejects.toThrow("cancelled");
  expect(calls).toBe(0);
});

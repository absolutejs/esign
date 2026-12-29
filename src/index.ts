import { requireScopedResolver } from "@absolutejs/linked-providers";
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import {
  recordESignProblem,
  watchESign,
  watchESignProvider,
} from "./healthLog";

export { watchESignOAuth, watchESignProvider } from "./healthLog";

export type ESignStatus =
  | "draft"
  | "pending"
  | "completed"
  | "declined"
  | "cancelled"
  | "expired";
export type SignerStatus = "pending" | "signed" | "declined";
export type ESignSigner = {
  id: string;
  name: string;
  email: string;
  order?: number;
};
export type SignatureField = {
  signerId: string;
  documentId: string;
  page: number;
  x: number;
  y: number;
  width: number;
  height: number;
};
export type ESignDocument = { id: string; name: string; bytes: Uint8Array };
export type CreateSignatureRequest = {
  reference: string;
  title: string;
  documents: ESignDocument[];
  signers: ESignSigner[];
  /** Coordinates in each provider's 72-DPI document coordinate space; page is one-based. */
  fields: SignatureField[];
  returnUrl: string;
  webhookUrl?: string;
};
export type SignatureRequest = {
  id: string;
  provider: string;
  reference?: string;
  status: ESignStatus;
  signers: {
    id: string;
    name: string;
    email: string;
    status: SignerStatus;
    signedAt?: string;
  }[];
  completedAt?: string;
};
export type SigningSession = {
  url: string;
  expiresAt?: string;
  mode: "redirect" | "embedded";
  clientId?: string;
};
export type WebhookEvent = {
  id: string;
  requestId: string;
  type: string;
  occurredAt: string;
};
export type ProviderCapabilities = {
  embeddedSigning: boolean;
  orderedSigning: boolean;
  cancellation: boolean;
  separateAuditDownload: boolean;
};
export type ESignProvider = {
  id: string;
  capabilities: ProviderCapabilities;
  createRequest(input: CreateSignatureRequest): Promise<SignatureRequest>;
  getRequest(id: string): Promise<SignatureRequest>;
  createSigningSession(input: {
    requestId: string;
    signerId: string;
    returnUrl: string;
  }): Promise<SigningSession>;
  downloadCompleted(
    id: string,
    artifact?: "document" | "audit",
  ): Promise<Uint8Array>;
  cancelRequest(id: string, reason: string): Promise<void>;
  /** A verified callback is a reconciliation hint, never proof that a document is signed. */
  verifyWebhook(body: string, headers: Headers): WebhookEvent | null;
  webhookAcknowledgement: string;
};
export type AccessTokenSource = string | (() => string | Promise<string>);
export type ProviderHttpOptions = { fetch?: typeof fetch; timeoutMs?: number };
export class ESignError extends Error {
  constructor(
    readonly provider: string,
    readonly code:
      | "invalid_input"
      | "unauthorized"
      | "not_found"
      | "rate_limited"
      | "provider_error"
      | "unsupported"
      | "not_completed"
      | "invalid_response",
    message: string,
    readonly httpStatus?: number,
  ) {
    super(message);
    this.name = "ESignError";
  }
}
export const providerToken = async (source: AccessTokenSource) => {
  const token = typeof source === "function" ? await source() : source;
  if (!token.trim())
    throw new ESignError(
      "oauth",
      "unauthorized",
      "Connect a provider account before signing.",
    );
  return token;
};
export const requestProvider = async (
  provider: string,
  url: string,
  init: RequestInit,
  options: ProviderHttpOptions = {},
) => {
  // Do not automatically retry POSTs: an ambiguous timeout may have created a request.
  init.signal?.throwIfAborted();
  const deadline = AbortSignal.timeout(options.timeoutMs ?? 30000);
  const response = await (options.fetch ?? fetch)(url, {
    ...init,
    signal: init.signal ? AbortSignal.any([init.signal, deadline]) : deadline,
    redirect: "error",
  });
  if (!response.ok) {
    const code =
      response.status === 401 || response.status === 403
        ? "unauthorized"
        : response.status === 404
          ? "not_found"
          : response.status === 429
            ? "rate_limited"
            : "provider_error";
    // Vendor response bodies may contain signer data or credentials. Keep errors bounded and private.
    throw new ESignError(
      provider,
      code,
      `${provider} request failed (${response.status}).`,
      response.status,
    );
  }
  return response;
};
export const validateRequest = (input: CreateSignatureRequest) => {
  const fail = (message: string): never => {
    throw new ESignError("esign", "invalid_input", message);
  };
  if (
    !input.reference.trim() ||
    input.reference.length > 64 ||
    !input.title.trim() ||
    input.title.length > 100
  )
    fail(
      "A reference (up to 64 characters) and title (up to 100) are required.",
    );
  if (
    !input.documents.length ||
    !input.signers.length ||
    input.documents.length > 10 ||
    input.signers.length > 20
  )
    fail("Provide 1–10 PDFs and 1–20 signers.");
  for (const values of [input.documents, input.signers]) {
    if (
      new Set(values.map((value) => value.id)).size !== values.length ||
      values.some((value) => !/^[A-Za-z0-9_-]{1,64}$/.test(value.id))
    )
      fail(
        "Document and signer IDs must be unique and use letters, numbers, underscores, or hyphens.",
      );
  }
  if (
    new Set(input.signers.map((signer) => signer.email.trim().toLowerCase()))
      .size !== input.signers.length
  )
    fail("Each signer needs a distinct email address.");
  for (const signer of input.signers) {
    if (
      !signer.name.trim() ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(signer.email) ||
      (signer.order !== undefined &&
        (!Number.isInteger(signer.order) || signer.order < 1))
    )
      fail(
        "Each signer needs a name, valid email, and positive routing order.",
      );
    if (!input.fields.some((field) => field.signerId === signer.id))
      fail("Place at least one signature field for each signer.");
  }
  for (const doc of input.documents) {
    if (
      !doc.name.trim() ||
      doc.bytes.length > 10 * 1024 * 1024 ||
      new TextDecoder().decode(doc.bytes.slice(0, 5)) !== "%PDF-"
    )
      fail("Documents must be PDFs up to 10 MB each.");
  }
  for (const field of input.fields) {
    if (
      !input.documents.some((doc) => doc.id === field.documentId) ||
      !input.signers.some((signer) => signer.id === field.signerId)
    )
      fail(
        "Signature fields must refer to a document and signer in this request.",
      );
    if (
      ![field.page, field.x, field.y, field.width, field.height].every(
        Number.isFinite,
      ) ||
      !Number.isInteger(field.page) ||
      field.page < 1 ||
      field.x < 0 ||
      field.y < 0 ||
      field.width <= 0 ||
      field.height <= 0
    )
      fail("Signature field coordinates are invalid.");
  }
  validateReturnUrl(input.returnUrl);
  if (input.webhookUrl && new URL(input.webhookUrl).protocol !== "https:")
    fail("Webhook URLs must use HTTPS.");
};
export const validateReturnUrl = (value: string) => {
  const url = new URL(value);
  if (
    url.protocol !== "https:" &&
    !(
      url.protocol === "http:" &&
      ["localhost", "127.0.0.1"].includes(url.hostname)
    )
  )
    throw new ESignError(
      "esign",
      "invalid_input",
      "Signing return URLs must use HTTPS (or localhost for development).",
    );
};
export const secureDigestMatch = (actual: string, expected: string) => {
  const left = Buffer.from(actual);
  const right = Buffer.from(expected);
  return left.length === right.length && timingSafeEqual(left, right);
};
export const hmacDigest = (
  secret: string,
  input: string,
  encoding: "hex" | "base64",
) => createHmac("sha256", secret).update(input).digest(encoding);
export const documentDigest = (bytes: Uint8Array) =>
  createHash("sha256").update(bytes).digest("hex");
export const webhookDigest = (body: string) =>
  createHash("sha256").update(body).digest("hex");
export const reconcileSignatureRequest = async (
  provider: ESignProvider,
  id: string,
  expectedReference?: string,
) => {
  const current = await watchESignProvider(provider).getRequest(id);
  if (
    current.id !== id ||
    current.provider !== provider.id ||
    (expectedReference !== undefined && current.reference !== expectedReference)
  ) {
    recordESignProblem("status", `${provider.id}:match`, "invalid");
    throw new ESignError(
      provider.id,
      "invalid_response",
      "The provider response does not match the saved agreement.",
    );
  }
  return current;
};
export const resolveESignProvider = (
  providers: readonly ESignProvider[],
  id: string,
) => {
  const provider = providers.find((item) => item.id === id);
  if (!provider)
    throw new ESignError(
      id,
      "unsupported",
      "This e-sign provider is not connected.",
    );
  return watchESignProvider(provider);
};
export type OAuthTokens = {
  accessToken: string;
  refreshToken?: string;
  expiresAt: string;
};

/** Reuse the host's linked-provider resolver, including its ownership checks and token refresh. */
export const linkedESignProvider = async (
  resolver: import("@absolutejs/linked-providers").LinkedProviderCredentialResolver,
  input: { ownerRef: string; provider: string; bindingId?: string },
  factory: (
    credential: import("@absolutejs/linked-providers").ResolvedLinkedProviderCredential,
    token: AccessTokenSource,
  ) => ESignProvider,
) => {
  // Recorded for `@absolutejs/esign/health`. An owner without a connection
  // is the app's flow, not a failure; a resolver or token refresh failing is.
  const resolve = async () => {
    requireScopedResolver(resolver);
    const credential = await watchESign(
      "connection",
      `${input.provider}:credential`,
      () =>
        resolver.resolveCredential({
          ownerRef: input.ownerRef,
          connectorProvider: input.provider,
          bindingId: input.bindingId,
          purpose: "interactive_test",
        }),
    );
    if (
      !credential ||
      credential.ownerRef !== input.ownerRef ||
      credential.connectorProvider !== input.provider ||
      (input.bindingId !== undefined &&
        credential.bindingId !== input.bindingId)
    )
      throw new ESignError(
        input.provider,
        "unauthorized",
        "Connect your e-sign provider account first.",
      );
    return credential;
  };
  const credential = await resolve();
  const provider = factory(credential, async () => {
    const current = await resolve();
    if (
      current.bindingId !== credential.bindingId ||
      current.grantId !== credential.grantId ||
      current.externalAccountId !== credential.externalAccountId
    )
      throw Error("Linked e-sign account changed");
    return (
      await watchESign("connection", input.provider + ":token", () =>
        resolver.getAccessToken(current, { minValidityMs: 60000 }),
      )
    ).accessToken;
  });
  if (provider.id !== input.provider)
    throw new ESignError(
      input.provider,
      "invalid_response",
      "The signing provider does not match the linked account.",
    );
  return watchESignProvider(provider);
};

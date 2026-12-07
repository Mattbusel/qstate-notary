// Pay per call over HTTP 402 (x402 v2, USDC on Base) for the qstate notary.
// Ported from shop-tensorust lib/x402.ts (live on Base mainnet since Nov 2026), same x402 2.28 packages.
//
// Traps carried over:
//  - x402.org's public facilitator answers for Base mainnet and cannot settle it. Mainnet ALWAYS goes through Coinbase's
//    CDP facilitator with CDP_API_KEY_ID/SECRET; without those keys the rail is OFF rather than quoting a payment that
//    cannot complete.
//  - A REST resource is the bare endpoint URL: CDP's Bazaar validator probes it (POST, empty or {} body) and an input-less
//    call must answer 402 with the same terms an agent pays.
// Money rules: the work runs after the payment verifies and the payment settles before the result goes out; a call that
// fails (bad input, signing error) is never settled, so it costs nothing.
//
// MCP follows the x402 MCP transport (same wire format as @x402/mcp):
//   unpaid call -> tool result { isError: true, structuredContent: PaymentRequired, content[0].text: that JSON }
//   paid retry  -> the same tools/call with the PaymentPayload in params._meta["x402/payment"]
//   success     -> the normal tool result with the SettleResponse in result._meta["x402/payment-response"]
//
// Env: PAYMENTS=x402, X402_NETWORK=base-mainnet | base-sepolia, X402_PAY_TO=0x..., CDP_API_KEY_ID, CDP_API_KEY_SECRET.

export const CDP_FACILITATOR = "https://api.cdp.coinbase.com/platform/v2/x402";
const PUBLIC_FACILITATOR = "https://x402.org/facilitator";
const NETWORKS = { "base-mainnet": "eip155:8453", "base-sepolia": "eip155:84532" };
const LABEL = { "eip155:8453": "Base", "eip155:84532": "Base Sepolia (testnet)" };
export const USDC = { "eip155:8453": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "eip155:84532": "0x036CbD53842c5426634e7929541eC2318f3dCF7e" };
export const MCP_PAYMENT_KEY = "x402/payment";
export const MCP_RECEIPT_KEY = "x402/payment-response";
const MAX_TIMEOUT_SECONDS = 120;
const SERVICE_NAME = "Tensorust qstate notary";

const env = (n) => {
  const v = process.env[n];
  if (!v) return undefined;
  const c = v.replace(/^﻿/, "").trim();
  return c || undefined;
};
const warned = new Set();
const warnOnce = (m) => { if (!warned.has(m)) { warned.add(m); console.error(m); } };
export const usd = (cents) => `$${(cents / 100).toFixed(2)}`;

export function x402Config() {
  if (env("PAYMENTS") !== "x402") return null;
  const payTo = env("X402_PAY_TO");
  if (!payTo || !/^0x[0-9a-fA-F]{40}$/.test(payTo)) { warnOnce("x402: X402_PAY_TO missing or not an address, the rail is off"); return null; }
  const networkName = env("X402_NETWORK") ?? "";
  const network = NETWORKS[networkName];
  if (!network) { warnOnce("x402: X402_NETWORK must be base-mainnet or base-sepolia, the rail is off"); return null; }
  const keyId = env("CDP_API_KEY_ID"), keySecret = env("CDP_API_KEY_SECRET");
  const cdp = keyId && keySecret ? { keyId, keySecret } : null;
  const base = { payTo, network, networkName, networkLabel: LABEL[network] };
  if (networkName === "base-mainnet") {
    if (!cdp) { warnOnce("x402: base-mainnet without CDP_API_KEY_ID/SECRET, the rail is off"); return null; }
    return { ...base, facilitatorUrl: CDP_FACILITATOR, cdp };
  }
  const facilitatorUrl = env("X402_FACILITATOR_URL") ?? (cdp ? CDP_FACILITATOR : PUBLIC_FACILITATOR);
  return { ...base, facilitatorUrl, cdp: facilitatorUrl === CDP_FACILITATOR ? cdp : null };
}

let cached = null;
function resourceServer(c) {
  const key = `${c.network}|${c.facilitatorUrl}|${c.cdp?.keyId ?? ""}`;
  if (cached?.key === key) return cached.server;
  const server = (async () => {
    const { HTTPFacilitatorClient, x402ResourceServer } = await import("@x402/core/server");
    const { ExactEvmScheme } = await import("@x402/evm/exact/server");
    const fc = { url: c.facilitatorUrl, timeoutMs: 45_000 };
    if (c.cdp) {
      const { createFacilitatorConfig } = await import("@coinbase/x402");
      fc.createAuthHeaders = createFacilitatorConfig(c.cdp.keyId, c.cdp.keySecret).createAuthHeaders;
    }
    const s = new x402ResourceServer(new HTTPFacilitatorClient(fc)).register(c.network, new ExactEvmScheme());
    await s.initialize();
    return s;
  })();
  cached = { key, server };
  server.catch((e) => {
    console.error("x402: facilitator initialisation failed:", e instanceof Error ? e.message : e);
    if (cached?.server === server) cached = null;
  });
  return server;
}

const discoveryMemo = new Map();
/** Bazaar discovery extension (CDP rejects a hand-written {bazaar:{info}}; declareDiscoveryExtension is required). */
export function discovery(key, cfg) {
  let m = discoveryMemo.get(key);
  if (!m) {
    m = (async () => {
      try {
        const { declareDiscoveryExtension } = await import("@x402/extensions/bazaar");
        return declareDiscoveryExtension(cfg);
      } catch (e) {
        console.error("x402: discovery extension failed:", e instanceof Error ? e.message : e);
        return undefined;
      }
    })();
    discoveryMemo.set(key, m);
  }
  return m;
}

async function terms(p, error, payload) {
  const c = x402Config();
  if (!c) return null;
  try {
    const s = await resourceServer(c);
    const requirements = await s.buildPaymentRequirements({ scheme: "exact", payTo: c.payTo, price: usd(p.cents), network: c.network, maxTimeoutSeconds: MAX_TIMEOUT_SECONDS });
    const paymentRequired = await s.createPaymentRequiredResponse(
      requirements,
      { url: p.resource, description: p.description, mimeType: "application/json", serviceName: SERVICE_NAME, ...(p.tags ? { tags: p.tags.filter((t) => /^[\x20-\x7e]{1,32}$/.test(t)).slice(0, 5) } : {}) },
      error ?? `Payment required: ${usd(p.cents)} in USDC on ${c.networkLabel} for this call.`,
      p.extensions,
      undefined,
      payload,
    );
    return { s, requirements, paymentRequired };
  } catch (e) {
    console.error("x402: building terms failed:", e instanceof Error ? e.message : e);
    return null;
  }
}

async function check(t, payload) {
  if (!payload || payload.x402Version !== 2 || !payload.accepted) return { ok: false, reason: "Send an x402 version 2 payment payload for the terms in this response." };
  const req = t.s.findMatchingRequirements(t.paymentRequired.accepts, payload);
  if (!req) return { ok: false, reason: "The payment does not match these terms (price, asset, network or pay-to). Sign the terms in this response." };
  const ext = t.s.validateExtensions(t.paymentRequired, payload);
  if (!ext.valid) return { ok: false, reason: ext.invalidReason ?? "The payment's extensions do not match these terms." };
  const declared = t.paymentRequired.extensions ?? {};
  try {
    const { resolvePaymentFlowPhases } = await import("@x402/core/server");
    const phases = resolvePaymentFlowPhases(t.s.getPaymentFlow(payload, req));
    const v = await t.s.verifyPayment(payload, req, declared);
    if (!v.isValid) return { ok: false, reason: `The payment did not verify: ${v.invalidMessage || v.invalidReason || "rejected by the facilitator"}.` };
    let early = null;
    if (phases.settleBeforeHandler) {
      early = await t.s.settlePayment(payload, req, declared, undefined, undefined, "before-handler");
      if (!early.success) return { ok: false, reason: `Payment settlement failed: ${early.errorMessage || early.errorReason || "refused"}.` };
    }
    return {
      ok: true,
      settle: async () => {
        if (early && !phases.settleAfterHandler) return { ok: true, receipt: early };
        try {
          const r = await t.s.settlePayment(payload, req, declared, undefined, undefined, "after-handler");
          if (r.success) return { ok: true, receipt: r };
          console.error("x402: settlement refused:", r.errorReason, r.errorMessage);
          return { ok: false, reason: r.errorMessage || r.errorReason || "Settlement was refused." };
        } catch (e) {
          console.error("x402: settlement failed:", e instanceof Error ? e.message : e);
          const why = refusal(e);
          return { ok: false, reason: why ? `Settlement was refused (${why}).` : "Settlement could not be completed." };
        }
      },
    };
  } catch (e) {
    console.error("x402: verification failed:", e instanceof Error ? e.message : e);
    const why = refusal(e);
    return { ok: false, reason: why ? `The payment was rejected (${why}). Sign a fresh payment for these terms.` : "The payment could not be verified right now. Nothing was charged; try again." };
  }
}

function refusal(e) {
  const r = e ?? {};
  const why = [r.invalidReason ?? r.errorReason, r.invalidMessage ?? r.errorMessage].filter(Boolean).join(": ");
  return why ? why.slice(0, 300) : null;
}

/** Public description of the rail. Never includes secrets. */
export function payInfo() {
  const c = x402Config();
  if (!c) return null;
  return {
    protocol: "x402", x402Version: 2, scheme: "exact", network: c.network, network_name: c.networkLabel, asset: "USDC", asset_address: USDC[c.network], pay_to: c.payTo,
    facilitator: c.facilitatorUrl,
    http: { request_header: "PAYMENT-SIGNATURE", terms_header: "PAYMENT-REQUIRED", receipt_header: "PAYMENT-RESPONSE" },
    mcp: { terms: "tool result with isError true and structuredContent = PaymentRequired", payment: `params._meta["${MCP_PAYMENT_KEY}"]`, receipt: `result._meta["${MCP_RECEIPT_KEY}"]` },
  };
}

// ---------------------------------------------------------------- REST

export const CORS = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET, POST, OPTIONS", "Access-Control-Allow-Headers": "content-type, authorization, payment-signature, mcp-session-id, mcp-protocol-version", "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE" };
export const REST_HEADERS = { ...CORS, "Cache-Control": "no-store" };

export function json(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body, null, 1), { status, headers: { "content-type": "application/json; charset=utf-8", ...REST_HEADERS, ...headers } });
}

async function quoteResponse(p, error, payload, extra) {
  const c = x402Config();
  if (!c) return json({ error: "Pay-per-call is switched off right now. Nothing was charged.", ...extra }, 503, { "Retry-After": "60" });
  const t = await terms(p, error, payload);
  if (!t) return json({ error: "Pay-per-call is briefly unavailable (the payment facilitator did not answer). Nothing was charged. Try again.", ...extra }, 503, { "Retry-After": "10" });
  const { encodePaymentRequiredHeader } = await import("@x402/core/http");
  const body = {
    ...t.paymentRequired,
    price: { usd: (p.cents / 100).toFixed(2), amount: t.requirements[0]?.amount, asset: "USDC", network: c.networkLabel, pay_to: c.payTo },
    how_to_pay: "x402 v2: sign the terms in the PAYMENT-REQUIRED header (the same object as this body's accepts) with your wallet, then repeat this exact request with the signed payload, base64-encoded, in a PAYMENT-SIGNATURE header. USDC moves by an EIP-3009 authorization, so the paying wallet needs no ETH for gas. Any x402 client does this for you (@x402/fetch, @x402/axios, x402HTTPClient from @x402/core). Settlement happens only when the receipt is signed; a failed call is never charged.",
    ...extra,
  };
  return json(body, 402, { "PAYMENT-REQUIRED": encodePaymentRequiredHeader(t.paymentRequired) });
}

/** Gate a REST call: { response } (send as is) or { settle } once the payment verified. Work, then settle, then respond. */
export async function requirePayment(req, p, extra = {}) {
  const sig = req.headers.get("payment-signature");
  if (!sig) {
    if (req.headers.get("x-payment")) return { response: await quoteResponse(p, "This endpoint speaks x402 version 2: send the payment in PAYMENT-SIGNATURE (the X-PAYMENT header is version 1).", undefined, extra) };
    return { response: await quoteResponse(p, undefined, undefined, extra) };
  }
  const t = await terms(p);
  if (!t) return { response: await quoteResponse(p, undefined, undefined, extra) };
  let payload;
  try {
    const { decodePaymentSignatureHeader } = await import("@x402/core/http");
    payload = decodePaymentSignatureHeader(sig);
  } catch {
    return { response: await quoteResponse(p, "The PAYMENT-SIGNATURE header could not be read (expected base64 JSON of an x402 v2 PaymentPayload).", undefined, extra) };
  }
  const g = await check(t, payload);
  if (!g.ok) return { response: await quoteResponse(p, g.reason, payload, extra) };
  return { settle: g.settle };
}

export async function receiptHeader(r) {
  const { encodePaymentResponseHeader } = await import("@x402/core/http");
  return encodePaymentResponseHeader(r);
}

// ---------------------------------------------------------------- MCP

export async function mcpPayment(params, req) {
  const m = params?._meta?.[MCP_PAYMENT_KEY];
  if (m && typeof m === "object" && "x402Version" in m && "payload" in m) return m;
  const sig = req.headers.get("payment-signature");
  if (!sig) return null;
  try {
    const { decodePaymentSignatureHeader } = await import("@x402/core/http");
    return decodePaymentSignatureHeader(sig);
  } catch {
    return null;
  }
}

export async function mcpQuote(p, error, payload) {
  const c = x402Config();
  if (!c) return { isError: true, content: [{ type: "text", text: "Pay-per-call is switched off right now; nothing was charged. Use verify_receipt, verify_signature and get_public_key, which are free." }] };
  const t = await terms(p, error, payload);
  if (!t) return { isError: true, content: [{ type: "text", text: "Pay-per-call is briefly unavailable (the payment facilitator did not answer). Nothing was charged. Try again shortly." }] };
  const hint = `This call costs ${usd(p.cents)} in USDC on ${c.networkLabel}, paid per call over x402 with no account. An x402 MCP client (for example createx402MCPClient from @x402/mcp) pays by itself: it signs the terms above and repeats this tools/call with the signed payload in params._meta["${MCP_PAYMENT_KEY}"]; the payment receipt comes back in result._meta["${MCP_RECEIPT_KEY}"]. You are charged only when the notary receipt is signed. The same call is available over HTTP: POST ${p.resource}.`;
  return { isError: true, structuredContent: t.paymentRequired, content: [{ type: "text", text: JSON.stringify(t.paymentRequired) }, { type: "text", text: hint }] };
}

/** Verify the payment, run the tool, settle, and only then return the result with its receipt in _meta. */
export async function mcpPaid(p, payload, run) {
  const t = await terms(p);
  if (!t) return mcpQuote(p);
  const g = await check(t, payload);
  if (!g.ok) return mcpQuote(p, g.reason, payload);
  const r = await run();
  if (r.isError) return r;
  const s = await g.settle();
  if (!s.ok) return mcpQuote(p, `Payment settlement failed: ${s.reason} No receipt was sent and nothing was charged.`);
  return { ...r, _meta: { ...(r._meta ?? {}), [MCP_RECEIPT_KEY]: s.receipt } };
}

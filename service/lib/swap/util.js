// Shared helpers for qstate swap: input checks, fetch with timeout, USD valuation, canonical hashing.
import { createHash } from "node:crypto";
import { CHAINS, NATIVE, WSOL } from "./config.js";

export class SwapError extends Error {
  constructor(message, status = 400, extra) { super(message); this.status = status; this.extra = extra; }
}

export const sha256hex = (s) => createHash("sha256").update(s).digest("hex");

export const isEvmAddr = (a) => /^0x[0-9a-fA-F]{40}$/.test(String(a ?? ""));
export const isSolAddr = (a) => /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(String(a ?? ""));
export const isTronAddr = (a) => /^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(String(a ?? ""));

/** Normalise a token for a chain: EVM lowercase 0x address (native = 0xeeee...), Solana base58 mint (SOL = wSOL mint). */
export function normToken(chain, t, field = "token") {
  const c = CHAINS[chain];
  const s = String(t ?? "").trim();
  if (c.kind === "evm") {
    if (/^(eth|native|bnb|matic|pol|avax)$/i.test(s)) return NATIVE.toLowerCase();
    if (!isEvmAddr(s)) throw new SwapError(`${field} must be a 0x token address on ${c.label} (or "native")`);
    return s.toLowerCase();
  }
  if (c.kind === "bitcoin") { if (!/^(btc|native)$/i.test(s)) throw new SwapError(`${field} on Bitcoin must be "BTC"`); return "btc"; }
  if (c.kind === "tron") {
    if (/^(trx|native)$/i.test(s)) return "trx";
    if (!isTronAddr(s)) throw new SwapError(`${field} must be a Tron token address (T...) or "TRX"`);
    return s;
  }
  if (/^(sol|native)$/i.test(s)) return WSOL;
  if (!isSolAddr(s)) throw new SwapError(`${field} must be a Solana mint address (or "SOL")`);
  return s;
}

export function normAddr(chain, a, field) {
  const c = CHAINS[chain];
  const s = String(a ?? "").trim();
  if (c.kind === "evm") { if (!isEvmAddr(s)) throw new SwapError(`${field} must be a 0x address`); return s.toLowerCase(); }
  if (c.kind === "bitcoin") { if (!/^(bc1[02-9ac-hj-np-z]{8,87}|[13][1-9A-HJ-NP-Za-km-z]{25,34})$/.test(s)) throw new SwapError(`${field} must be a Bitcoin address`); return s; }
  if (c.kind === "tron") { if (!isTronAddr(s)) throw new SwapError(`${field} must be a Tron address`); return s; }
  if (!isSolAddr(s)) throw new SwapError(`${field} must be a Solana address`);
  return s;
}

export function normAmount(v, field = "sell_amount") {
  const s = String(v ?? "").trim();
  if (!/^[1-9][0-9]{0,77}$/.test(s)) throw new SwapError(`${field} must be a positive integer in the token's base units (e.g. 1000000 = 1 USDC)`);
  return s;
}

export async function getJson(url, { method = "GET", headers = {}, body, timeoutMs = 12000 } = {}) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const r = await fetch(url, { method, headers: { accept: "application/json", ...(body ? { "content-type": "application/json" } : {}), ...headers }, body: body ? JSON.stringify(body) : undefined, signal: ctl.signal });
    const text = await r.text();
    let json;
    try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text.slice(0, 500) }; }
    return { ok: r.ok, status: r.status, json };
  } catch (e) {
    return { ok: false, status: 0, json: { error: e?.name === "AbortError" ? "timeout" : String(e?.message ?? e) } };
  } finally { clearTimeout(t); }
}

// ------------------------------------------------------------------ USD valuation (DefiLlama coins API, free, no key)

const llamaId = (chain, token) => {
  const c = CHAINS[chain];
  if (c.kind === "bitcoin") return "coingecko:bitcoin";
  if (c.kind === "tron" && token === "trx") return "coingecko:tron";
  if (c.kind === "evm" && token.toLowerCase() === NATIVE.toLowerCase()) return `${c.llama}:${c.wrapped.toLowerCase()}`;
  return `${c.llama}:${token}`;
};

/** {price, decimals, symbol, confidence} per token, or null when DefiLlama has no price. */
export async function tokenInfo(chain, tokens) {
  const ids = [...new Set(tokens.map((t) => llamaId(chain, t)))];
  const r = await getJson(`https://coins.llama.fi/prices/current/${ids.map(encodeURIComponent).join(",")}?searchWidth=4h`, { timeoutMs: 6000 });
  const coins = r.json?.coins ?? {};
  const out = {};
  for (const t of tokens) {
    const id = llamaId(chain, t);
    const c = coins[id] ?? coins[id.toLowerCase()];
    const native = CHAINS[chain].kind === "evm" && t.toLowerCase() === NATIVE.toLowerCase();
    out[t] = c ? { price: c.price, decimals: c.decimals ?? (native ? 18 : CHAINS[chain].kind === "bitcoin" ? 8 : CHAINS[chain].kind === "tron" && t === "trx" ? 6 : undefined), symbol: CHAINS[chain].kind === "bitcoin" ? "BTC" : CHAINS[chain].kind === "tron" && t === "trx" ? "TRX" : native ? (CHAINS[chain].id === 56 ? "BNB" : CHAINS[chain].id === 137 ? "POL" : CHAINS[chain].id === 43114 ? "AVAX" : "ETH") : c.symbol, confidence: c.confidence } : null;
  }
  return out;
}

export function usdValue(amount, info) {
  if (!info || info.decimals == null || !(info.price > 0)) return null;
  const v = Number(BigInt(amount)) / 10 ** info.decimals * info.price;
  return Number.isFinite(v) ? Math.round(v * 100) / 100 : null;
}

export const bps = (amount, b) => (BigInt(amount) * BigInt(b)) / 10000n;

/** Canonical JSON (sorted keys) for hashing structured records. */
export function canonicalJson(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v ?? null);
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  return `{${Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`).join(",")}}`;
}

// Spending policies with post-quantum t-of-n approvals.
//
// A policy lists n approver public keys (qstate hybrid keys: ML-DSA-87 + an SLH-DSA parameter set), a threshold t,
// per-swap and daily USD limits, and optional allow-lists of chains, tokens and taker wallets. A swap that breaks any
// rule gets no transaction until t distinct approvers sign the exact swap intent (chain, tokens, amount, taker, expiry,
// nonce) with qstate::hybrid::sign; both the ML-DSA-87 and the SLH-DSA half of every signature must verify.
//
// Registering a policy needs a signature from every approver over the policy id (proof that each key is held).
// Replacing a policy ("supersedes") also needs t-of-n signatures from the old policy's approvers, so an agent that
// holds no approver key cannot loosen its own limits.
import { randomBytes } from "node:crypto";
import { qstate } from "../notary.mjs";
import { CHAINS, chainOf } from "./config.js";
import { db, migrate } from "./db.js";
import { SwapError, canonicalJson, normAddr, normToken, sha256hex } from "./util.js";
import { screenAddresses } from "./sanctions.js";

export const POLICY_FORMAT = "qstate-swap-policy/v1";
export const APPROVAL_FORMAT = "qstate-swap-approval/v1";
export const FIPS_CONTEXT = "tensorust.qstate-swap.v1";
export const MAX_APPROVERS = 10;
export const APPROVAL_MAX_SECONDS = 24 * 3600;
export const REQUOTE_WINDOW_MIN = 15;

const enc = new TextEncoder();
const hex = (b) => Buffer.from(b).toString("hex");

function decodeBytes(v, name) {
  const s = String(v ?? "").trim();
  if (!s) throw new SwapError(`${name} is required`);
  if (/^(0x)?[0-9a-fA-F]+$/.test(s) && s.replace(/^0x/, "").length % 2 === 0) return Buffer.from(s.replace(/^0x/, ""), "hex");
  return Buffer.from(s, "base64");
}

/** Decode and check an approver key: qstate hybrid ML-DSA-87 + SLH-DSA. */
export function approverKey(v) {
  const w = qstate();
  const pk = decodeBytes(v, "approver public key");
  let suite;
  try { suite = w.public_key_suite(pk); } catch (e) { throw new SwapError(`approver public key does not decode as a qstate key: ${e?.message ?? e}`); }
  if (!/^mldsa87\+slh-/.test(suite)) throw new SwapError(`approver keys must be hybrid ML-DSA-87 + SLH-DSA (e.g. mldsa87+slh-shake-256f); got ${suite}`);
  return { fingerprint: hex(w.fingerprint(pk)), suite, public_key_hex: hex(pk) };
}

/** Validate and normalise a policy document (the id is the SHA-256 of its canonical JSON). */
export function normalizePolicy(p) {
  if (!p || typeof p !== "object" || Array.isArray(p)) throw new SwapError("policy must be an object");
  const approvers = Array.isArray(p.approvers) ? p.approvers : [];
  if (approvers.length < 1 || approvers.length > MAX_APPROVERS) throw new SwapError(`approvers must list 1 to ${MAX_APPROVERS} qstate public keys (hex)`);
  const keys = approvers.map((a) => approverKey(typeof a === "object" && a ? a.public_key ?? a.public_key_hex : a));
  if (new Set(keys.map((k) => k.fingerprint)).size !== keys.length) throw new SwapError("approvers must be distinct keys");
  const threshold = Number(p.threshold ?? (keys.length >= 2 ? 2 : 1));
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > keys.length) throw new SwapError(`threshold must be an integer from 1 to ${keys.length}`);
  const lim = p.limits ?? {};
  const usd = (v, n) => {
    if (v == null || v === "") return null;
    const x = Number(v);
    if (!Number.isFinite(x) || x < 0) throw new SwapError(`limits.${n} must be a non-negative number of US dollars`);
    return Math.round(x * 100) / 100;
  };
  const limits = { per_swap_usd: usd(lim.per_swap_usd, "per_swap_usd"), daily_usd: usd(lim.daily_usd, "daily_usd") };
  let chains = null;
  if (p.chains != null && !(Array.isArray(p.chains) && p.chains.includes("*"))) {
    if (!Array.isArray(p.chains) || !p.chains.length) throw new SwapError('chains must be a non-empty array of chain names (or ["*"])');
    chains = [...new Set(p.chains.map((c) => { const k = chainOf(c); if (!k) throw new SwapError(`unknown chain ${c}`); return k; }))].sort();
  }
  let tokens = null;
  if (p.tokens != null) {
    if (typeof p.tokens !== "object" || Array.isArray(p.tokens)) throw new SwapError("tokens must map chain name -> array of token addresses");
    tokens = {};
    for (const [c, list] of Object.entries(p.tokens)) {
      const k = chainOf(c);
      if (!k) throw new SwapError(`unknown chain ${c} in tokens`);
      if (!Array.isArray(list)) throw new SwapError(`tokens.${c} must be an array`);
      tokens[k] = [...new Set(list.map((t) => normToken(k, t, `tokens.${c}`)))].sort();
    }
  }
  let takers = null;
  if (p.takers != null) {
    if (!Array.isArray(p.takers) || !p.takers.length) throw new SwapError("takers must be a non-empty array of wallet addresses");
    takers = [...new Set(p.takers.map((a) => {
      const s = String(a).trim();
      return /^0x/i.test(s) ? normAddr("base", s, "takers[]") : normAddr("solana", s, "takers[]");
    }))].sort();
  }
  const label = p.label == null ? "" : String(p.label).slice(0, 120);
  const supersedes = p.supersedes ? String(p.supersedes).trim().toLowerCase() : null;
  if (supersedes && !/^[0-9a-f]{64}$/.test(supersedes)) throw new SwapError("supersedes must be a policy id (64 hex characters)");
  const nonce = p.nonce == null ? "" : String(p.nonce).slice(0, 64);
  const doc = { version: POLICY_FORMAT, label, approvers: keys.map((k) => k.public_key_hex), threshold, limits, chains, tokens, takers, supersedes, nonce };
  return { doc, keys, id: sha256hex(canonicalJson(doc)) };
}

export const policyMessage = (id, supersedes) => [POLICY_FORMAT, `policy=${id}`, `supersedes=${supersedes ?? ""}`].join("\n");

/** Which of `keys` produced a valid hybrid signature over `message` (both halves must verify). Returns fingerprints. */
export function verifiedSigners(message, keys, signatures) {
  if (!Array.isArray(signatures)) return { signers: [], errors: ["signatures must be an array of {signature, fingerprint?}"] };
  const w = qstate();
  const msg = enc.encode(message), ctx = enc.encode(FIPS_CONTEXT);
  const signers = new Set();
  const errors = [];
  signatures.slice(0, MAX_APPROVERS * 2).forEach((s, i) => {
    let sig;
    try { sig = decodeBytes(s?.signature, `signatures[${i}].signature`); } catch (e) { errors.push(e.message); return; }
    const want = s?.fingerprint ? String(s.fingerprint).toLowerCase() : s?.public_key ? (() => { try { return approverKey(s.public_key).fingerprint; } catch { return "?"; } })() : null;
    const cands = want ? keys.filter((k) => k.fingerprint === want) : keys;
    if (want && !cands.length) { errors.push(`signatures[${i}]: key ${want.slice(0, 16)}... is not an approver of this policy`); return; }
    let ok = false, halves = null;
    for (const k of cands) {
      if (signers.has(k.fingerprint)) continue;
      let bits;
      try { bits = w.verify(Buffer.from(k.public_key_hex, "hex"), msg, ctx, sig); } catch (e) { halves = `decode error: ${e?.message ?? e}`; continue; }
      if (bits === 3) { signers.add(k.fingerprint); ok = true; break; }
      halves = `ml_dsa ${(bits & 1) === 1 ? "ok" : "FAILED"}, slh_dsa ${(bits & 2) === 2 ? "ok" : "FAILED"}`;
    }
    if (!ok) errors.push(`signatures[${i}]: no approver key verifies this signature over the message${halves ? ` (${halves})` : ""}`);
  });
  return { signers: [...signers], errors };
}

function summary(row, spent) {
  const d = row.doc;
  return {
    policy_id: row.id, label: d.label || undefined, threshold: row.threshold, approvers: row.approvers.map((a) => ({ fingerprint: a.fingerprint, suite: a.suite })),
    limits: d.limits, chains: d.chains ?? "any", tokens: d.tokens ?? "any", takers: d.takers ?? "any",
    supersedes: row.supersedes ?? undefined, superseded_by: row.superseded_by ?? undefined, created_at: row.created_at,
    ...(spent != null ? { spent_today_usd: spent, day: new Date().toISOString().slice(0, 10) + " (UTC)" } : {}),
  };
}

export async function getPolicyRow(id) {
  await migrate();
  const s = String(id ?? "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(s)) throw new SwapError("policy_id must be 64 hex characters");
  const rows = await db()`select * from qswap_policy where id = ${s}`;
  if (!rows.length) throw new SwapError(`policy ${s} not found`, 404);
  return rows[0];
}

export async function spentToday(policyId) {
  const r = await db()`select coalesce(sum(usd), 0)::float8 as s from qswap_release where policy_id = ${policyId} and counted and created_at >= (date_trunc('day', now() at time zone 'utc') at time zone 'utc')`;
  return Math.round(Number(r[0].s) * 100) / 100;
}

export async function getPolicy(id) {
  const row = await getPolicyRow(id);
  return summary(row, await spentToday(row.id));
}

/** Prepare (no signatures) or register a policy. */
export async function registerPolicy(body) {
  await migrate();
  const { doc, keys, id } = normalizePolicy(body?.policy ?? body);
  await screenAddresses(doc.takers ?? []);
  const message = policyMessage(id, doc.supersedes);
  const howto = { policy_id: id, message, fips_context: FIPS_CONTEXT, signers_needed: `every approver (${keys.length})${doc.supersedes ? " plus the old policy's threshold of its approvers" : ""}` };
  const existing = await db()`select * from qswap_policy where id = ${id}`;
  if (existing.length) return { status: 200, body: { registered: true, already_existed: true, policy: summary(existing[0], await spentToday(id)) } };
  if (!body?.signatures) return { status: 202, body: { registered: false, ...howto, next: "Each approver signs `message` with its qstate key (qstate::hybrid::sign, FIPS context above); POST the same policy again with signatures: [{fingerprint, signature (base64 or hex)}]." } };
  const own = verifiedSigners(message, keys, body.signatures);
  const missing = keys.filter((k) => !own.signers.includes(k.fingerprint)).map((k) => k.fingerprint);
  if (missing.length) return { status: 403, body: { registered: false, error: "every approver must sign the policy message (proof that each key is held)", missing_signers: missing, errors: own.errors, ...howto } };
  let old = null;
  if (doc.supersedes) {
    old = await getPolicyRow(doc.supersedes);
    if (old.superseded_by) throw new SwapError(`policy ${old.id} was already superseded by ${old.superseded_by}`, 409);
    const oldKeys = old.approvers;
    const o = verifiedSigners(message, oldKeys, body.signatures);
    if (o.signers.length < old.threshold) return { status: 403, body: { registered: false, error: `replacing policy ${old.id} needs ${old.threshold} of its ${oldKeys.length} approvers to sign the new policy message; ${o.signers.length} verified`, errors: o.errors, ...howto } };
  }
  const sql = db();
  const q = [sql`insert into qswap_policy (id, doc, approvers, threshold, supersedes) values (${id}, ${JSON.stringify(doc)}::jsonb, ${JSON.stringify(keys)}::jsonb, ${doc.threshold}, ${doc.supersedes}) on conflict (id) do nothing`];
  if (old) q.push(sql`update qswap_policy set superseded_by = ${id} where id = ${old.id} and superseded_by is null`);
  await sql.transaction(q);
  const row = (await sql`select * from qswap_policy where id = ${id}`)[0];
  return { status: 201, body: { registered: true, policy: summary(row, 0) } };
}

// ------------------------------------------------------------------ evaluation and approvals

/** Rules a swap breaks under a policy (empty = within policy). */
export function violations(row, swap, spent) {
  const d = row.doc;
  const v = [];
  if (row.superseded_by) v.push({ rule: "policy_superseded", detail: `policy replaced by ${row.superseded_by}; use that policy_id` });
  if (d.chains && !d.chains.includes(swap.chain)) v.push({ rule: "chain_not_allowed", detail: `${swap.chain} is not in ${d.chains.join(", ")}` });
  if (swap.dest_chain && d.chains && !d.chains.includes(swap.dest_chain)) v.push({ rule: "chain_not_allowed", detail: `destination ${swap.dest_chain} is not in ${d.chains.join(", ")}` });
  const tl = d.tokens ?? {};
  if (tl[swap.chain] && !tl[swap.chain].includes(swap.sell_token)) v.push({ rule: "token_not_allowed", detail: `sell token ${swap.sell_token} is not allowed on ${swap.chain}` });
  const bc = swap.dest_chain ?? swap.chain;
  if (tl[bc] && !tl[bc].includes(swap.buy_token)) v.push({ rule: "token_not_allowed", detail: `buy token ${swap.buy_token} is not allowed on ${bc}` });
  if (d.takers && !d.takers.includes(swap.taker)) v.push({ rule: "taker_not_allowed", detail: `taker ${swap.taker} is not in the policy's wallets` });
  const L = d.limits ?? {};
  if ((L.per_swap_usd != null || L.daily_usd != null) && swap.usd == null) v.push({ rule: "unpriced_token", detail: "no USD price for the sell token, so the USD limits cannot be checked" });
  if (L.per_swap_usd != null && swap.usd != null && swap.usd > L.per_swap_usd) v.push({ rule: "over_per_swap_limit", detail: `$${swap.usd} > per-swap limit $${L.per_swap_usd}` });
  if (L.daily_usd != null && swap.usd != null && spent + swap.usd > L.daily_usd) v.push({ rule: "over_daily_limit", detail: `$${spent} already released today + $${swap.usd} > daily limit $${L.daily_usd}` });
  return v;
}

const intentFields = (s) => [`policy=${s.policy_id}`, `chain=${s.chain}`, `dest_chain=${s.dest_chain ?? ""}`, `sell_token=${s.sell_token}`, `buy_token=${s.buy_token}`, `sell_amount=${s.sell_amount}`, `taker=${s.taker}`, `recipient=${s.recipient ?? s.taker}`];

/** Re-quotes of the same un-approved intent inside the window are not counted twice against the daily limit. */
export const intentId = (s) => sha256hex(["qstate-swap-intent/v1", ...intentFields(s)].join("\n"));

export const approvalMessage = (s, expires, nonce) => [APPROVAL_FORMAT, ...intentFields(s), `expires=${expires}`, `nonce=${nonce}`].join("\n");

export function approvalRequest(row, s, v) {
  const expires = new Date(Date.now() + 30 * 60 * 1000).toISOString().replace(/\.\d+Z$/, "Z");
  const nonce = randomBytes(16).toString("hex");
  return {
    required: true, reasons: v, threshold: row.threshold, approvers: row.approvers.map((a) => a.fingerprint),
    message: approvalMessage(s, expires, nonce), fips_context: FIPS_CONTEXT, expires, nonce,
    next: `Have ${row.threshold} of the ${row.approvers.length} approvers sign \`message\` (qstate::hybrid::sign with their ML-DSA-87 + SLH-DSA key, FIPS context ${FIPS_CONTEXT}), then repeat this request unchanged plus approval: {expires, nonce} and approvals: [{fingerprint, signature}]. Signatures can be made offline with scripts/qswap-approver.mjs or the qstate crate.`,
  };
}

/** Check t-of-n approvals for this exact swap. Returns {ok, signers, intent_id} or {ok:false, error}. */
export async function checkApprovals(row, s, approval, approvals) {
  const expires = String(approval?.expires ?? "");
  const nonce = String(approval?.nonce ?? "");
  if (!/^[0-9a-f]{16,64}$/.test(nonce)) return { ok: false, error: "approval.nonce must be 16 to 64 lowercase hex characters (use the nonce from the approval request)" };
  const t = Date.parse(expires);
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(expires) || !Number.isFinite(t)) return { ok: false, error: "approval.expires must be an ISO time like 2026-12-07T12:00:00Z" };
  if (t <= Date.now()) return { ok: false, error: `approval expired at ${expires}` };
  if (t > Date.now() + APPROVAL_MAX_SECONDS * 1000) return { ok: false, error: "approval.expires is more than 24 hours ahead" };
  const message = approvalMessage(s, expires, nonce);
  const { signers, errors } = verifiedSigners(message, row.approvers, approvals);
  if (signers.length < row.threshold) return { ok: false, error: `${signers.length} of ${row.threshold} required approvals verified`, errors, message };
  const id = sha256hex(message);
  const used = await db()`select 1 from qswap_release where intent_id = ${id} and approved and created_at < now() - make_interval(mins => ${REQUOTE_WINDOW_MIN}) limit 1`;
  if (used.length) return { ok: false, error: "this approval was already used for a released swap; request a new approval" };
  return { ok: true, signers, intent_id: id, message };
}

/**
 * Atomically record a release. For a policy with a daily limit and no approval, the insert happens only if the day's
 * counted total stays within the limit (advisory lock per policy, so concurrent quotes cannot overspend).
 * Returns the release id, or null when the daily limit would be exceeded.
 */
export async function recordRelease(r) {
  await migrate();
  const sql = db();
  const daily = r.policy?.doc?.limits?.daily_usd ?? null;
  const policyId = r.policy?.id ?? null;
  const lockKey = policyId ?? `nopolicy:${r.taker}`;
  const res = await sql.transaction([
    sql`select pg_advisory_xact_lock(hashtext(${lockKey}))`,
    sql`with prior as (
          select exists(select 1 from qswap_release where intent_id = ${r.intent_id} and coalesce(policy_id, '') = coalesce(${policyId}::text, '') and created_at > now() - make_interval(mins => ${REQUOTE_WINDOW_MIN})) as p
        ), spent as (
          select coalesce(sum(usd), 0) as s from qswap_release where ${policyId}::text is not null and policy_id = ${policyId} and counted and created_at >= (date_trunc('day', now() at time zone 'utc') at time zone 'utc')
        )
        insert into qswap_release (id, policy_id, intent_id, counted, chain, dest_chain, source, taker, sell_token, buy_token, sell_amount, usd, approved, approvers, tx_to, tx_data_hash, order_uid, fee_bps, fee_recipient, fee_token, fee_amount, partner, partner_bps, partner_paid)
        select ${r.id}, ${policyId}, ${r.intent_id}, not prior.p, ${r.chain}, ${r.dest_chain ?? null}, ${r.source}, ${r.taker}, ${r.sell_token}, ${r.buy_token}, ${r.sell_amount}, ${r.usd}, ${r.approved}, ${r.approvers ? JSON.stringify(r.approvers) : null}::jsonb, ${r.tx_to ?? null}, ${r.tx_data_hash ?? null}, ${r.order_uid ?? null}, ${r.fee_bps}, ${r.fee_recipient}, ${r.fee_token ?? null}, ${r.fee_amount ?? null}, ${r.partner ?? null}, ${r.partner_bps ?? 0}, ${r.partner_paid ?? null}
        from prior, spent
        where ${r.approved} or ${daily}::numeric is null or prior.p or spent.s + coalesce(${r.usd}::numeric, 0) <= ${daily}::numeric
        returning id, counted`,
  ]);
  const row = res[1]?.[0];
  return row ? { id: row.id, counted: row.counted } : null;
}

export { CHAINS };

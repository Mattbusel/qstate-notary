// Revenue share with projects that integrate qstate swap. A partner project sends `partner: "<id>"` with its quotes and
// receives up to half of the 0.85% integrator fee on the swaps it routes. The user pays 0.85% once either way.
//   - KyberSwap and Relay take several fee recipients, so the split happens inside the swap (Kyber) or in Relay's app
//     balances (each recipient claims its own): Tensorust never holds the partner's share.
//   - Every other source pays the whole fee to Tensorust; the partner's share accrues in a public ledger
//     (GET /api/swap/partners?id=<id>) and Tensorust pays it weekly to the partner's wallet.
// Partners are listed here (and optionally in the QSWAP_PARTNERS env JSON) so every share and wallet is public.
// No imports beyond config/util: the unit tests run without node_modules.
import { FEE_BPS, RECIPIENT } from "./config.js";
import { SwapError, isEvmAddr, isSolAddr } from "./util.js";

export const MAX_PARTNER_BPS = Math.floor(FEE_BPS / 2);

/** Sources that split the fee between several recipients inside the aggregator. */
export const ONCHAIN_SPLIT = new Set(["kyberswap", "relay"]);

const BUILTIN = {
  shkeeper: {
    name: "SHKeeper", url: "https://github.com/vsys-host/shkeeper.io", share_bps: MAX_PARTNER_BPS, evm: null, solana: null,
    note: "Auto-conversion of incoming payments (vsys-host/shkeeper.io#191). Wallet not named yet: the share accrues in the ledger until it is.",
  },
  hyperswitch: {
    name: "Hyperswitch (Juspay)", url: "https://github.com/juspay/hyperswitch", share_bps: MAX_PARTNER_BPS, evm: null, solana: null,
    note: "Tensorust Pay crypto connector in Hyperswitch. Wallet not named yet: the share accrues in the ledger until it is.",
  },
  invoiceninja: {
    name: "Invoice Ninja", url: "https://github.com/invoiceninja/invoiceninja", share_bps: MAX_PARTNER_BPS, evm: null, solana: null,
    note: "Tensorust Pay gateway driver in Invoice Ninja (invoiceninja/invoiceninja#1511). Wallet not named yet: the share accrues in the ledger until it is.",
  },
};

function validate(id, p) {
  if (!/^[a-z0-9][a-z0-9-]{1,31}$/.test(id)) throw new Error(`partner id ${id}: lowercase letters, digits and dashes, 2-32 chars`);
  const share = Number(p.share_bps);
  if (!Number.isInteger(share) || share < 1 || share > MAX_PARTNER_BPS) throw new Error(`partner ${id}: share_bps must be an integer from 1 to ${MAX_PARTNER_BPS}`);
  if (p.evm != null && !isEvmAddr(p.evm)) throw new Error(`partner ${id}: evm must be a 0x address or null`);
  if (p.solana != null && !isSolAddr(p.solana)) throw new Error(`partner ${id}: solana must be a base58 address or null`);
  return { id, name: String(p.name ?? id), url: p.url ?? null, share_bps: share, evm: p.evm ? p.evm.toLowerCase() : null, solana: p.solana ?? null, note: p.note ?? null };
}

let cache = null;
/** All partners: the built-in list plus QSWAP_PARTNERS (a JSON object keyed by id) from the deployment's environment. */
export function partners(env = process.env) {
  if (cache && env === process.env) return cache;
  const all = { ...BUILTIN };
  const extra = env.QSWAP_PARTNERS?.trim();
  if (extra) {
    let parsed;
    try { parsed = JSON.parse(extra); } catch { throw new Error("QSWAP_PARTNERS must be a JSON object keyed by partner id"); }
    Object.assign(all, parsed);
  }
  const out = Object.fromEntries(Object.entries(all).map(([id, p]) => [id, validate(id, p)]));
  if (env === process.env) cache = out;
  return out;
}

/** Resolve the `partner` input of a quote. Unknown ids do not fail the quote (an integration must not break if a
 * partner entry is retired): the swap goes ahead without a revenue share and says so in warnings. */
export function resolvePartner(input, warnings = [], list = partners()) {
  if (input == null || input === "") return null;
  const id = String(input).trim().toLowerCase();
  const p = list[id];
  if (!p) { warnings.push(`partner "${id}" is not registered, so no revenue share applies to this swap (registered: ${Object.keys(list).join(", ") || "none"}).`); return null; }
  return p;
}

/** How a fee of feeBps is shared for a source. Paid on-chain only where the source supports several recipients and the
 * partner has named an EVM wallet (Relay app fees are claimed by an EVM address even for Solana or Bitcoin origins). */
export function splitFor(partner, source, feeBps = FEE_BPS) {
  if (!partner) return { partner: null, tensorust_bps: feeBps, partner_bps: 0, paid: null };
  const pb = Math.min(partner.share_bps, Math.floor(feeBps / 2));
  const onchain = ONCHAIN_SPLIT.has(source) && Boolean(partner.evm);
  return { partner: partner.id, tensorust_bps: feeBps - pb, partner_bps: pb, paid: onchain ? "onchain" : "ledger" };
}

/** EVM fee recipient for a source. A partner-tagged swap whose share is paid from the ledger sends the whole fee to the
 * ops wallet, so the weekly sweeper can pay the partner's half before forwarding the rest (never to Matthew's wallet first). */
export function feeRecipientEvm(partner, source) {
  return partner && splitFor(partner, source).paid === "ledger" ? RECIPIENT.ops : RECIPIENT.evm;
}

/** KyberSwap fee parameters: comma-separated feeAmount/feeReceiver for several receivers (docs.kyberswap.com). */
export function kyberFee(split, feeBps = FEE_BPS, partner = null) {
  if (split?.paid === "onchain" && partner?.evm) return { feeAmount: `${split.tensorust_bps},${split.partner_bps}`, feeReceiver: `${RECIPIENT.evm},${partner.evm}` };
  return { feeAmount: String(feeBps), feeReceiver: partner ? RECIPIENT.ops : RECIPIENT.evm };
}

/** Relay appFees array: one entry per recipient, each claimed from its own Relay app balance. */
export function relayAppFees(split, feeBps = FEE_BPS, partner = null) {
  if (split?.paid === "onchain" && partner?.evm) return [{ recipient: RECIPIENT.ops, fee: String(split.tensorust_bps) }, { recipient: partner.evm, fee: String(split.partner_bps) }];
  return [{ recipient: RECIPIENT.ops, fee: String(feeBps) }];
}

/** The fee description that goes into every quote. */
export function feeShare(split, partner, source) {
  if (!split?.partner) return undefined;
  return {
    partner: split.partner, partner_name: partner.name, total_bps: split.tensorust_bps + split.partner_bps, tensorust_bps: split.tensorust_bps, partner_bps: split.partner_bps,
    paid: split.paid,
    how: split.paid === "onchain"
      ? (source === "relay" ? `Relay credits ${split.partner_bps} bps to ${partner.evm} and ${split.tensorust_bps} bps to Tensorust, each in its own Relay app balance.` : `The ${source} router sends ${split.partner_bps} bps to ${partner.evm} and ${split.tensorust_bps} bps to Tensorust inside this transaction.`)
      : `The ${source} fee goes to Tensorust in full; ${split.partner_bps} bps of it is owed to ${partner.name} and listed at /api/swap/partners?id=${partner.id}, paid weekly${partner.evm || partner.solana ? "" : " once the partner names a wallet"}. It accrues on executed swaps (confirmed through /api/swap/receipt or a filled deposit address).`,
  };
}

export function publicPartner(p) {
  return { id: p.id, name: p.name, url: p.url, share_bps: p.share_bps, share_percent: `${(p.share_bps / 100).toFixed(2)}% of each swap (${Math.round((p.share_bps / FEE_BPS) * 100)}% of the fee)`, wallets: { evm: p.evm, solana: p.solana }, note: p.note };
}

export function assertPartnerId(id, list = partners()) {
  const p = list[String(id ?? "").trim().toLowerCase()];
  if (!p) throw new SwapError(`unknown partner id; registered: ${Object.keys(list).join(", ")}`, 404);
  return p;
}

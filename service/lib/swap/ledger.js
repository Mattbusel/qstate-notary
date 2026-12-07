// Public partner ledger: what each partner project routed, what its share came to, what was paid in the swap itself
// (KyberSwap, Relay) and what Tensorust owes it from the ledger (every other source), minus weekly payouts.
import { FEE_BPS } from "./config.js";
import { db, migrate } from "./db.js";
import { assertPartnerId, partners, publicPartner } from "./partners.js";

const round = (x) => Math.round(Number(x ?? 0) * 100) / 100;

async function ensureDepositTables() {
  // The deposit tables are created on first use of /api/swap/deposit; the ledger must work before that.
  await db()`create table if not exists qswap_deposit_fill (
    request_id text primary key, deposit_address text not null, status text not null, in_tx text, out_tx text, usd numeric,
    partner text, partner_bps int not null default 0, partner_paid text, receipt jsonb, filled_at timestamptz not null default now())`;
}

export async function partnerLedger(params = {}) {
  const list = partners();
  if (!params.id) {
    return { status: 200, body: {
      partners: Object.values(list).map(publicPartner),
      rule: `A partner project passes partner: "<id>" with qstate swap quotes and deposit addresses and receives up to half of the ${(FEE_BPS / 100).toFixed(2)}% fee on the swaps it sends. The user pays ${(FEE_BPS / 100).toFixed(2)}% once. KyberSwap and Relay split the fee between Tensorust and the partner wallet themselves; for every other source the partner's share accrues here on executed swaps and Tensorust pays it weekly. Each partner's figures: /api/swap/partners?id=<id>.`,
    } };
  }
  const p = assertPartnerId(params.id, list);
  await migrate();
  await ensureDepositTables();
  const sql = db();
  const [rel, dep, paid, weeks] = await Promise.all([
    sql`select
          count(*)::int as quotes, coalesce(sum(usd), 0) as quoted_usd,
          count(*) filter (where executed_tx is not null)::int as executed, coalesce(sum(usd) filter (where executed_tx is not null), 0) as executed_usd,
          coalesce(sum(usd * partner_bps / 10000.0) filter (where executed_tx is not null and partner_paid = 'onchain'), 0) as onchain_share_usd,
          coalesce(sum(usd * partner_bps / 10000.0) filter (where executed_tx is not null and partner_paid = 'ledger'), 0) as ledger_share_usd
        from qswap_release where partner = ${p.id}`,
    sql`select count(*)::int as fills, coalesce(sum(usd), 0) as usd,
          coalesce(sum(usd * partner_bps / 10000.0) filter (where partner_paid = 'onchain'), 0) as onchain_share_usd,
          coalesce(sum(usd * partner_bps / 10000.0) filter (where partner_paid = 'ledger'), 0) as ledger_share_usd
        from qswap_deposit_fill where partner = ${p.id} and status = 'success'`,
    sql`select tx_hash, chain, token, amount, usd, period_end, note, created_at from qswap_partner_payout where partner = ${p.id} order by created_at desc`,
    sql`select to_char(date_trunc('week', executed_at), 'YYYY-MM-DD') as week, count(*)::int as swaps, coalesce(sum(usd), 0) as usd,
          coalesce(sum(usd * partner_bps / 10000.0) filter (where partner_paid = 'ledger'), 0) as owed_usd
        from qswap_release where partner = ${p.id} and executed_tx is not null group by 1 order by 1 desc limit 12`,
  ]);
  const r = rel[0], d = dep[0];
  const accrued = Number(r.ledger_share_usd) + Number(d.ledger_share_usd);
  const paidUsd = paid.reduce((a, x) => a + Number(x.usd), 0);
  return { status: 200, body: {
    partner: publicPartner(p),
    swaps: { quotes_released: r.quotes, quoted_usd: round(r.quoted_usd), executed: r.executed, executed_usd: round(r.executed_usd) },
    deposits: { filled: d.fills, usd: round(d.usd) },
    share: {
      paid_in_transaction_usd: round(Number(r.onchain_share_usd) + Number(d.onchain_share_usd)),
      ledger_accrued_usd: round(accrued),
      ledger_paid_usd: round(paidUsd),
      ledger_owed_usd: round(accrued - paidUsd),
      note: "USD values use the sell side at quote time. Ledger shares accrue only on executed swaps (confirmed through /api/swap/receipt) and filled deposits.",
    },
    weeks: weeks.map((w) => ({ week: w.week, swaps: w.swaps, usd: round(w.usd), owed_usd: round(w.owed_usd) })),
    payouts: paid.map((x) => ({ ...x, usd: round(x.usd) })),
  } };
}

// Postgres (Neon, free plan) for spending policies, released swaps and executed-swap receipts.
// Nothing here is a secret or a balance: the service holds no funds and stores no private keys.
import { neon } from "@neondatabase/serverless";

let sqlFn = null;
let ready = null;

export function db() {
  if (!sqlFn) {
    const url = process.env.QSWAP_DATABASE_URL || process.env.QSWAP_POSTGRES_URL;
    if (!url) throw new Error("QSWAP_DATABASE_URL is not configured");
    sqlFn = neon(url);
  }
  return sqlFn;
}

/** Create tables once per instance (idempotent). */
export function migrate() {
  if (!ready) {
    const sql = db();
    ready = (async () => {
      await sql`create table if not exists qswap_policy (
        id text primary key,
        doc jsonb not null,
        approvers jsonb not null,
        threshold int not null,
        supersedes text,
        superseded_by text,
        created_at timestamptz not null default now())`;
      await sql`create table if not exists qswap_release (
        id text primary key,
        policy_id text,
        intent_id text not null,
        counted boolean not null default true,
        chain text not null,
        dest_chain text,
        source text not null,
        taker text not null,
        sell_token text not null,
        buy_token text not null,
        sell_amount text not null,
        usd numeric,
        approved boolean not null default false,
        approvers jsonb,
        tx_to text,
        tx_data_hash text,
        order_uid text,
        fee_bps int,
        fee_recipient text,
        fee_token text,
        fee_amount text,
        created_at timestamptz not null default now(),
        executed_tx text,
        executed_at timestamptz,
        receipt jsonb)`;
      await sql`create index if not exists qswap_release_policy_time on qswap_release (policy_id, created_at)`;
      await sql`create index if not exists qswap_release_intent on qswap_release (intent_id, created_at)`;
      await sql`create index if not exists qswap_release_lookup on qswap_release (chain, taker, tx_to, created_at)`;
      await sql`create unique index if not exists qswap_release_executed on qswap_release (chain, executed_tx) where executed_tx is not null`;
      // Revenue share: which partner project sent the swap, its share and how that share is paid (onchain | ledger).
      await sql`alter table qswap_release add column if not exists partner text`;
      await sql`alter table qswap_release add column if not exists partner_bps int not null default 0`;
      await sql`alter table qswap_release add column if not exists partner_paid text`;
      await sql`create index if not exists qswap_release_partner on qswap_release (partner, created_at) where partner is not null`;
      // Weekly payouts of ledger-owed partner shares (written by Tensorust's payout job; one row per payment).
      await sql`create table if not exists qswap_partner_payout (
        tx_hash text primary key,
        partner text not null,
        chain text not null,
        token text not null,
        amount text not null,
        usd numeric not null,
        period_end date,
        note text,
        created_at timestamptz not null default now())`;
    })().catch((e) => { ready = null; throw e; });
  }
  return ready;
}

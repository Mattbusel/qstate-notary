// OFAC sanctions screening for qstate swap. Tensorust LLC is a US company: no quote, policy, CoW order or Zora deploy is
// prepared for a wallet listed on OFAC's SDN list.
//
// Primary source: the "Digital Currency Address - <asset>" identifiers in Treasury's SDN list (SDN.XML from the OFAC
// Sanctions List Service), refreshed daily by a Vercel cron into Postgres and cached per instance for 10 minutes.
// Secondary (EVM addresses only): Chainalysis' free on-chain sanctions oracle on Ethereum mainnet, checked with a short
// timeout; it can only add blocks, never remove one from the OFAC list.
// A blocked request answers HTTP 451; the only thing logged is the address and the list version.
import { SwapError, getJson } from "./util.js";

export const SDN_XML_URL = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML";
export const CHAINALYSIS_ORACLE = "0x40C57923924B5c5c5455c48D93317139ADDaC8fb";
const ORACLE_RPC = ["https://ethereum-rpc.publicnode.com", "https://eth.llamarpc.com"];
const CACHE_MS = 10 * 60 * 1000;

/** EVM addresses compare case-insensitively; everything else (BTC, TRON, Solana...) exactly. */
export const normSanctioned = (a) => {
  const s = String(a ?? "").trim();
  return /^0x[0-9a-fA-F]{40}$/.test(s) ? s.toLowerCase() : s;
};

/** Extract every digital-currency address from SDN.XML text. Pure: no I/O. */
export function parseSdnXml(xml) {
  const publish = xml.match(/<Publish_Date>([^<]+)<\/Publish_Date>/)?.[1] ?? null;
  const records = xml.match(/<Record_Count>([^<]+)<\/Record_Count>/)?.[1] ?? null;
  const re = /<idType>Digital Currency Address - ([^<]+)<\/idType>\s*<idNumber>([^<]+)<\/idNumber>/g;
  const seen = new Map();
  for (const m of xml.matchAll(re)) {
    const address = normSanctioned(m[2]);
    if (address && !seen.has(address)) seen.set(address, m[1].trim());
  }
  return { version: `SDN ${publish ?? "?"} (${records ?? "?"} records)`, publish_date: publish, record_count: records ? Number(records) : null, entries: [...seen].map(([address, asset]) => ({ address, asset })) };
}

/** Pure check against a Set of normalised addresses. Returns the listed addresses among `addrs`. */
export function listedIn(set, addrs) {
  return [...new Set(addrs.filter(Boolean).map(normSanctioned))].filter((a) => set.has(a));
}

// ------------------------------------------------------------------ storage (Postgres) and refresh

let cache = null; // {set, version, fetched_at, at}

async function sql() {
  const { db, migrate } = await import("./db.js");
  await migrate();
  const s = db();
  await s`create table if not exists qswap_sanctions (address text primary key, asset text not null)`;
  await s`create table if not exists qswap_sanctions_meta (id int primary key, version text not null, publish_date text, count int not null, fetched_at timestamptz not null default now())`;
  return s;
}

/** Download SDN.XML, extract the addresses and replace the stored list atomically. */
export async function refreshSanctions() {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 50000);
  let xml;
  try {
    const r = await fetch(SDN_XML_URL, { signal: ctl.signal, headers: { "user-agent": "tensorust-qstate-swap/1.0 (sanctions screening)" } });
    if (!r.ok) throw new Error(`SDN.XML HTTP ${r.status}`);
    xml = await r.text();
  } finally { clearTimeout(t); }
  const parsed = parseSdnXml(xml);
  if (parsed.entries.length < 100) throw new Error(`SDN.XML parsed only ${parsed.entries.length} digital-currency addresses; refusing to replace the stored list`);
  const s = await sql();
  const addrs = parsed.entries.map((e) => e.address), assets = parsed.entries.map((e) => e.asset);
  await s.transaction([
    s`delete from qswap_sanctions`,
    s`insert into qswap_sanctions (address, asset) select * from unnest(${addrs}::text[], ${assets}::text[])`,
    s`insert into qswap_sanctions_meta (id, version, publish_date, count, fetched_at) values (1, ${parsed.version}, ${parsed.publish_date}, ${addrs.length}, now())
      on conflict (id) do update set version = excluded.version, publish_date = excluded.publish_date, count = excluded.count, fetched_at = excluded.fetched_at`,
  ]);
  cache = null;
  return { version: parsed.version, addresses: addrs.length, by_asset: assets.reduce((o, a) => ((o[a] = (o[a] ?? 0) + 1), o), {}) };
}

export async function sanctionsList() {
  if (cache && Date.now() - cache.at < CACHE_MS) return cache;
  const s = await sql();
  let meta = (await s`select version, count, fetched_at from qswap_sanctions_meta where id = 1`)[0];
  if (!meta) { await refreshSanctions(); meta = (await s`select version, count, fetched_at from qswap_sanctions_meta where id = 1`)[0]; }
  const rows = await s`select address from qswap_sanctions`;
  cache = { set: new Set(rows.map((r) => r.address)), version: meta.version, fetched_at: meta.fetched_at, count: meta.count, at: Date.now() };
  return cache;
}

export async function sanctionsStatus() {
  const l = await sanctionsList();
  return { source: SDN_XML_URL, list_version: l.version, addresses: l.count, fetched_at: l.fetched_at, refresh: "daily (Vercel cron)", secondary: `Chainalysis sanctions oracle ${CHAINALYSIS_ORACLE} on Ethereum mainnet (EVM addresses)` };
}

async function oracleSanctioned(addr) {
  const data = "0xdf592f7d" + addr.slice(2).toLowerCase().padStart(64, "0"); // isSanctioned(address)
  for (const url of ORACLE_RPC) {
    const r = await getJson(url, { method: "POST", body: { jsonrpc: "2.0", id: 1, method: "eth_call", params: [{ to: CHAINALYSIS_ORACLE, data }, "latest"] }, timeoutMs: 2500 });
    if (r.ok && typeof r.json?.result === "string" && r.json.result.length >= 66) return BigInt(r.json.result) === 1n;
  }
  return false; // secondary source unavailable: the OFAC list check above still applies
}

/**
 * Throw HTTP 451 if any address is on the SDN list (or flagged by the Chainalysis oracle). Fails closed with 503 when the
 * OFAC list cannot be loaded.
 */
export async function screenAddresses(addrs) {
  const list = (addrs ?? []).filter((a) => a != null && String(a).trim() !== "");
  if (!list.length) return;
  let l;
  try { l = await sanctionsList(); }
  catch (e) { throw new SwapError("Sanctions screening is unavailable right now, so no transaction can be prepared. Try again shortly.", 503); }
  let hit = listedIn(l.set, list)[0];
  let version = l.version;
  if (!hit) {
    const evm = [...new Set(list.map(normSanctioned).filter((a) => /^0x[0-9a-f]{40}$/.test(a)))];
    const flags = await Promise.all(evm.map((a) => oracleSanctioned(a).catch(() => false)));
    const i = flags.indexOf(true);
    if (i >= 0) { hit = evm[i]; version = `${l.version}; Chainalysis oracle`; }
  }
  if (hit) {
    console.warn(`ofac-block ${hit} | ${version}`);
    throw new SwapError(`address ${hit} is sanctioned (OFAC SDN list, ${version}). Tensorust LLC cannot prepare transactions for it.`, 451, { sanctioned: true, list_version: version });
  }
}

// Base Builder Code attribution (ERC-8021). Base attributes onchain activity to an app through a data suffix appended to
// the transaction calldata: the ASCII codes, one length byte, schema id 0 and the 16-byte ERC-8021 marker. Contracts
// ignore trailing calldata; Base's indexers read the suffix. Builder Codes are the first step toward Base's builder
// rewards and grants ("unlocking rewards as the program expands", docs.base.org builder-codes).
// Checked Dec 7 2026 with eth_call on Base mainnet: the same 0x, KyberSwap, Velora, LI.FI and deBridge transactions
// returned identical results with and without the suffix.

const env = (n) => {
  const v = process.env[n];
  return v && v.trim() ? v.trim() : undefined;
};

/** Tensorust's Base Builder Code (Base Dashboard project for the ops wallet). Set QSWAP_BASE_BUILDER_CODE="off" to disable. */
export const BUILDER_CODE = env("QSWAP_BASE_BUILDER_CODE") ?? "bc_lcib7n7a";

const ERC8021_MARKER = "80218021802180218021802180218021";

/** ERC-8021 schema 0 suffix for one or more codes, as bare hex (no 0x). Same bytes as ox's Attribution.toDataSuffix. */
export function dataSuffix(codes) {
  const joined = Buffer.from(codes.join(","), "ascii");
  if (!joined.length || joined.length > 255) throw new Error("ERC-8021 codes must be 1-255 bytes");
  return joined.toString("hex") + joined.length.toString(16).padStart(2, "0") + "00" + ERC8021_MARKER;
}

// Sources whose swap transaction is a plain contract call that ignores trailing calldata. Relay is left out because its
// solvers identify a deposit by the request id in the calldata; CoW orders, THORChain memos and deposit addresses carry
// no calldata of ours.
const SUFFIX_SOURCES = new Set(["0x", "kyberswap", "velora", "lifi", "debridge"]);

const applies = (chain, source, tx) =>
  chain === "base" && Boolean(BUILDER_CODE) && BUILDER_CODE !== "off" && SUFFIX_SOURCES.has(source) &&
  Boolean(tx) && typeof tx.data === "string" && /^0x[0-9a-fA-F]*$/.test(tx.data);

/** Append the Builder Code suffix to an unsigned Base transaction. Returns a new tx, or the same one when not applicable. */
export function withBuilderCode(chain, source, tx) {
  if (!applies(chain, source, tx)) return tx;
  const suffix = dataSuffix([BUILDER_CODE]);
  if (tx.data.toLowerCase().endsWith(suffix)) return tx;
  // 16 gas per non-zero calldata byte; pad an explicit gas limit so the extra bytes cannot push it over.
  const gas = tx.gas != null && /^\d+$/.test(String(tx.gas)) ? String(BigInt(tx.gas) + BigInt((suffix.length / 2) * 16 + 500)) : tx.gas;
  return { ...tx, data: tx.data + suffix, ...(gas !== undefined ? { gas } : {}) };
}

/** What the quote tells the caller about the suffix (null when none was added). */
export function attributionInfo(chain, source, tx) {
  if (!applies(chain, source, tx)) return null;
  return { erc8021: { codes: [BUILDER_CODE], suffix: "0x" + dataSuffix([BUILDER_CODE]) }, note: "Base Builder Code suffix (ERC-8021) appended to the transaction calldata so Base attributes the swap to Tensorust; contracts ignore trailing calldata. It costs about 470 gas." };
}

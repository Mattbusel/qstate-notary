// Zora coins (Base): create a coin with Tensorust as platform referrer. Zora's docs (v2.2.0+ coins): the platform
// referrer receives 20% of the coin's total trading fees for the coin's life, paid automatically on every swap in the
// backing currency (typically ZORA). Returns the unsigned deploy call(s) for the creator's own wallet.
import { RECIPIENT } from "./config.js";
import { SwapError, getJson, isEvmAddr } from "./util.js";
import { screenAddresses } from "./sanctions.js";

export async function zoraCreateCoin(input) {
  const creator = String(input?.creator ?? "").trim();
  if (!isEvmAddr(creator)) throw new SwapError("creator must be the 0x address that will sign the deploy transaction");
  const name = String(input?.name ?? "").trim(), symbol = String(input?.symbol ?? "").trim();
  if (!name || name.length > 64) throw new SwapError("name is required (up to 64 characters)");
  if (!/^[A-Za-z0-9]{1,16}$/.test(symbol)) throw new SwapError("symbol must be 1-16 letters or digits");
  const uri = String(input?.metadata_uri ?? "").trim();
  if (!/^(ipfs:\/\/|https:\/\/)\S+$/.test(uri)) throw new SwapError("metadata_uri must be an ipfs:// or https:// URI of the coin's metadata JSON");
  await screenAddresses([creator, input?.payout_recipient]);
  const currency = ["CREATOR_COIN", "ZORA", "ETH", "CREATOR_COIN_OR_ZORA"].includes(input?.currency) ? input.currency : "ZORA";
  const body = { creator, name, symbol, metadata: { type: "RAW_URI", uri }, currency, chainId: 8453, platformReferrer: RECIPIENT.evm };
  if (input?.payout_recipient && isEvmAddr(input.payout_recipient)) body.payoutRecipientOverride = input.payout_recipient;
  const r = await getJson("https://api-sdk.zora.engineering/create/content", { method: "POST", body, timeoutMs: 15000 });
  if (!r.ok || !Array.isArray(r.json?.calls)) throw new SwapError(`Zora: ${r.json?.error ?? r.json?.message ?? `HTTP ${r.status}`}`, 502);
  return { status: 200, body: {
    chain: "base", predicted_coin_address: r.json.predictedCoinAddress, backing_currency: r.json.backingCurrency ?? currency,
    transactions: r.json.calls.map((c) => ({ chainId: 8453, from: creator.toLowerCase(), to: c.to, data: c.data, value: String(c.value ?? "0") })),
    fee: { platform_referrer: RECIPIENT.evm, share: "20% of the coin's total trading fees for the coin's life (Zora coins v2.2.0+ docs)", paid: "automatically on every swap, in the backing currency", docs: "https://docs.zora.co/coins/contracts/earning-referral-rewards" },
    disclosure: `Tensorust LLC is set as this coin's platform referrer, so Zora's protocol pays Tensorust the platform-referrer share of the coin's trading fees (see Zora's fee docs). The creator signs the deploy transaction; Tensorust holds nothing.`,
  } };
}

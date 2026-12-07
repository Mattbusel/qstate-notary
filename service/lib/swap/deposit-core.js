// Deposit-address payments and conversions (Relay), the parts with no I/O so the unit tests run without node_modules.
// The payer (or a payment processor's payout job) sends funds to an address; Relay converts them and delivers to the
// recipient, on the same chain or another one, including Bitcoin and Solana. Nothing here holds funds: the deposit
// address belongs to Relay's protocol, refunds go to refund_to, and the fee is split through Relay's appFees.
// Origins and destinations: the EVM chains, Solana, Bitcoin and Tron.
import { CHAINS, FEE_BPS, NATIVE, WSOL, chainOf } from "./config.js";
import { SwapError, normAddr, normAmount, normToken } from "./util.js";
import { relayAppFees, resolvePartner, splitFor } from "./partners.js";

export const RELAY_BTC = "bc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqmql8k8";
const RELAY_SOL = "11111111111111111111111111111111";
const RELAY_EVM_NATIVE = "0x0000000000000000000000000000000000000000";
const RELAY_TRX = "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb";

/** Relay's currency id for a normalised token. */
export function relayCurrency(chain, token) {
  const k = CHAINS[chain].kind;
  if (k === "evm") return token === NATIVE.toLowerCase() ? RELAY_EVM_NATIVE : token;
  if (k === "solana") return token === WSOL ? RELAY_SOL : token;
  if (k === "tron") return token === "trx" ? RELAY_TRX : token;
  return RELAY_BTC;
}

/**
 * Validate a deposit request.
 *   chain/sell_token: what gets deposited. dest_chain/buy_token: what the recipient gets (dest_chain defaults to chain).
 *   recipient: who receives buy_token. refund_to: an address on `chain` that gets failed or extra deposits back.
 *   buy_amount: exact output (an invoice). The address is single-use and expects exactly deposit.amount.
 *   sell_amount: for a conversion address (no buy_amount): the expected deposit, used to price the quote. The address
 *   is reusable unless single_use is true; every deposit converts at the rate of the moment it arrives.
 */
export function parseDeposit(input, warnings = []) {
  const chain = chainOf(input.chain);
  if (!chain || !CHAINS[chain].relay) throw new SwapError(`chain must be one of: ${Object.keys(CHAINS).filter((c) => CHAINS[c].relay).join(", ")}`);
  const dest = input.dest_chain != null && input.dest_chain !== "" ? chainOf(input.dest_chain) : chain;
  if (!dest || !CHAINS[dest].relay) throw new SwapError(`dest_chain must be one of: ${Object.keys(CHAINS).filter((c) => CHAINS[c].relay).join(", ")}`);
  const sell_token = normToken(chain, input.sell_token, "sell_token");
  const buy_token = normToken(dest, input.buy_token, "buy_token");
  if (chain === dest && sell_token === buy_token) throw new SwapError("sell_token and buy_token are the same on the same chain: pay the recipient directly, no conversion is needed");
  const recipient = normAddr(dest, input.recipient, "recipient");
  const refund_to = normAddr(chain, input.refund_to, "refund_to");
  const exactOut = input.buy_amount != null && input.buy_amount !== "";
  const amount = exactOut ? normAmount(input.buy_amount, "buy_amount") : normAmount(input.sell_amount, "sell_amount");
  const single_use = exactOut ? true : input.single_use === true || input.single_use === "true";
  const partner = resolvePartner(input.partner, warnings);
  const split = splitFor(partner, "relay", FEE_BPS);
  return { chain, dest_chain: dest, sell_token, buy_token, recipient, refund_to, mode: exactOut ? "exact_output" : "convert", amount, single_use, partner, split };
}

/** The Relay POST /quote/v3 body for a parsed deposit request. */
export function relayDepositBody(d, referrer = "tensorust.com") {
  return {
    user: d.refund_to,
    recipient: d.recipient,
    originChainId: CHAINS[d.chain].relay,
    destinationChainId: CHAINS[d.dest_chain].relay,
    originCurrency: relayCurrency(d.chain, d.sell_token),
    destinationCurrency: relayCurrency(d.dest_chain, d.buy_token),
    amount: d.amount,
    tradeType: d.mode === "exact_output" ? "EXACT_OUTPUT" : "EXACT_INPUT",
    useDepositAddress: true,
    strict: d.single_use,
    refundTo: d.refund_to,
    appFees: relayAppFees(d.split, FEE_BPS, d.partner),
    referrer,
  };
}

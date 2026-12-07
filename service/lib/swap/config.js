// qstate swap: fee schedule, fee recipients, chains and the aggregators each chain routes through.
// The service never holds funds: it returns unsigned transactions (or an EIP-712 order) for the caller's own wallet, and
// each aggregator's own contract pays the integrator fee straight to the recipient below at execution.

const env = (n) => {
  const v = process.env[n];
  return v && v.trim() ? v.trim() : undefined;
};

// Integrator fee, basis points of the trade. 85 bps = 0.85%: the going rate for in-wallet and agent swaps on 2026-12-07
// (MetaMask 0.875%, Phantom 0.85%, Zerion 0.8%, Solana trading bots ~1%). CoW Protocol caps partner fees at 100 bps.
export const FEE_BPS = Number(env("QSWAP_FEE_BPS") ?? 85);
export const FEE_BASIS =
  "0.85% of the trade, the going rate for in-wallet and agent swaps on 2026-12-07: MetaMask 0.875%, Phantom 0.85% (select pairs), Zerion 0.8%, Solana trading bots about 1%. It is charged through each aggregator's own integrator-fee parameter and is shown in every quote.";

export const RECIPIENT = {
  // Paid on-chain at execution by the 0x / KyberSwap / CoW contracts: no claim step, so Matthew's self-custody wallet.
  evm: env("QSWAP_FEE_RECIPIENT_EVM") ?? "0x5f2dAbA9EA8B95d86195412A24F3Ab0168791696",
  // Relay app fees accrue off-chain and are claimed with a signed message; LI.FI forwards to a portal-configured wallet.
  // Both use the Tensorust ops wallet, whose key Tensorust holds.
  ops: env("QSWAP_FEE_RECIPIENT_OPS") ?? "0xb19c8FB898Cb41d20A7fC6c5319472CE27EF12B2",
  solana: env("QSWAP_FEE_RECIPIENT_SOL") ?? "52RE8JRB3YmJYEUX7Xuuf5oCPTB9Jx1gw8CLSKcqQjEF",
};

export const KEYS = {
  zerox: () => env("ZEROX_API_KEY"),
  relay: () => env("RELAY_API_KEY"),
  lifi: () => env("LIFI_API_KEY"),
  lifiIntegrator: () => env("LIFI_INTEGRATOR"),
  jupiter: () => env("JUPITER_API_KEY"),
  kyberClient: () => env("KYBER_CLIENT_ID") ?? "tensorust-qstate",
};

export const NATIVE = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE";
export const ZERO = "0x0000000000000000000000000000000000000000";
export const WSOL = "So11111111111111111111111111111111111111112";

// Public RPCs (read-only: allowance checks, receipts, Solana simulation). Override with QSWAP_RPC_<CHAIN>.
const rpc = (name, ...urls) => [env(`QSWAP_RPC_${name.toUpperCase()}`), ...urls].filter(Boolean);

export const CHAINS = {
  ethereum: { kind: "evm", id: 1, label: "Ethereum", kyber: "ethereum", cow: "mainnet", llama: "ethereum", relay: 1, lifi: 1,
    rpc: rpc("ethereum", "https://ethereum-rpc.publicnode.com", "https://eth.llamarpc.com"), explorer: "https://etherscan.io/tx/",
    wrapped: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
    majors: ["0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", "0xdac17f958d2ee523a2206206994597c13d831ec7", "0x6b175474e89094c44da98b954eedeac495271d0f", "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", "0x2260fac5e5542a773aa44fbcfedf7c193bc2c599"] },
  base: { kind: "evm", id: 8453, label: "Base", kyber: "base", cow: "base", llama: "base", relay: 8453, lifi: 8453,
    rpc: rpc("base", "https://base-rpc.publicnode.com", "https://mainnet.base.org"), explorer: "https://basescan.org/tx/",
    wrapped: "0x4200000000000000000000000000000000000006",
    majors: ["0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", "0x4200000000000000000000000000000000000006", "0x50c5725949a6f0c72e6c4a641f24049a917db0cb", "0xfde4c96c8593536e31f229ea8f37b2ada2699bb2", "0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf"] },
  arbitrum: { kind: "evm", id: 42161, label: "Arbitrum One", kyber: "arbitrum", cow: "arbitrum_one", llama: "arbitrum", relay: 42161, lifi: 42161,
    rpc: rpc("arbitrum", "https://arbitrum-one-rpc.publicnode.com", "https://arb1.arbitrum.io/rpc"), explorer: "https://arbiscan.io/tx/",
    wrapped: "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1",
    majors: ["0xaf88d065e77c8cc2239327c5edb3a432268e5831", "0x82af49447d8a07e3bd95bd0d56f35241523fbab1", "0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9", "0xda10009cbd5d07dd0cecc66161fc93d7c9000da1", "0x2f2a2543b76a4166549f7aab2e75bef0aefc5b0f"] },
  optimism: { kind: "evm", id: 10, label: "OP Mainnet", kyber: "optimism", cow: null, llama: "optimism", relay: 10, lifi: 10,
    rpc: rpc("optimism", "https://optimism-rpc.publicnode.com", "https://mainnet.optimism.io"), explorer: "https://optimistic.etherscan.io/tx/",
    wrapped: "0x4200000000000000000000000000000000000006",
    majors: ["0x0b2c639c533813f4aa9d7837caf62653d097ff85", "0x4200000000000000000000000000000000000006", "0x94b008aa00579c1307b0ef2c499ad98a8ce58e58", "0xda10009cbd5d07dd0cecc66161fc93d7c9000da1"] },
  polygon: { kind: "evm", id: 137, label: "Polygon PoS", kyber: "polygon", cow: "polygon", llama: "polygon", relay: 137, lifi: 137,
    rpc: rpc("polygon", "https://polygon-bor-rpc.publicnode.com", "https://polygon-rpc.com"), explorer: "https://polygonscan.com/tx/",
    wrapped: "0x0d500B1d8E8eF31E21C99d1Db9A6444d3ADf1270",
    majors: ["0x3c499c542cef5e3811e1192ce70d8cc03d5c3359", "0x0d500b1d8e8ef31e21c99d1db9a6444d3adf1270", "0xc2132d05d31c914a87c6611c10748aeb04b58e8f", "0x7ceb23fd6bc0add59e62ac25578270cff1b9f619"] },
  bsc: { kind: "evm", id: 56, label: "BNB Smart Chain", kyber: "bsc", cow: "bnb", llama: "bsc", relay: 56, lifi: 56,
    rpc: rpc("bsc", "https://bsc-rpc.publicnode.com", "https://bsc-dataseed.bnbchain.org"), explorer: "https://bscscan.com/tx/",
    wrapped: "0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c",
    majors: ["0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d", "0x55d398326f99059ff775485246999027b3197955", "0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c"] },
  avalanche: { kind: "evm", id: 43114, label: "Avalanche C-Chain", kyber: "avalanche", cow: "avalanche", llama: "avax", relay: 43114, lifi: 43114,
    rpc: rpc("avalanche", "https://avalanche-c-chain-rpc.publicnode.com", "https://api.avax.network/ext/bc/C/rpc"), explorer: "https://snowtrace.io/tx/",
    wrapped: "0xB31f66AA3C1e785363F0875A1B74E27b85FD66c7",
    majors: ["0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e", "0xb31f66aa3c1e785363f0875a1b74e27b85fd66c7", "0x9702230a8ea53601f5cd2dc00fdbc13d4df4a8c7"] },
  linea: { kind: "evm", id: 59144, label: "Linea", kyber: "linea", cow: "linea", llama: "linea", relay: 59144, lifi: 59144,
    rpc: rpc("linea", "https://linea-rpc.publicnode.com", "https://rpc.linea.build"), explorer: "https://lineascan.build/tx/",
    wrapped: "0xe5D7C2a44FfDDf6b295A15c148167daaAf5Cf34f",
    majors: ["0x176211869ca2b568f2a7d4ee941e073a821ee1ff", "0xe5d7c2a44ffddf6b295a15c148167daaaf5cf34f"] },
  bitcoin: { kind: "bitcoin", label: "Bitcoin", llama: "coingecko", cross_chain_only: true, explorer: "https://mempool.space/tx/", majors: ["btc"] },
  solana: { kind: "solana", label: "Solana", llama: "solana", relay: 792703809, lifi: 1151111081099710,
    rpc: rpc("solana", "https://api.mainnet-beta.solana.com", "https://solana-rpc.publicnode.com"), explorer: "https://solscan.io/tx/",
    majors: ["EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB", WSOL] },
};

export const CHAIN_IDS = Object.fromEntries(Object.entries(CHAINS).filter(([, c]) => c.id).map(([k, c]) => [c.id, k]));

export function chainOf(name) {
  if (name == null || name === "") return null;
  const s = String(name).trim().toLowerCase();
  if (CHAINS[s]) return s;
  if (/^\d+$/.test(s) && CHAIN_IDS[Number(s)]) return CHAIN_IDS[Number(s)];
  const alias = { eth: "ethereum", mainnet: "ethereum", arb: "arbitrum", "arbitrum-one": "arbitrum", op: "optimism", matic: "polygon", bnb: "bsc", avax: "avalanche", sol: "solana" };
  return alias[s] ?? null;
}

// Which aggregator collects the fee, how it is paid, who keeps a share. Shown in /api/swap and in every quote.
export const SOURCES = {
  "0x": { name: "0x Swap API v2 (AllowanceHolder)", kind: "transaction", chains: ["ethereum", "base", "arbitrum", "optimism", "polygon", "bsc", "avalanche", "linea"],
    fee: "swapFeeBps + swapFeeRecipient + swapFeeToken; the 0x Settler contract transfers the fee to the recipient inside the swap transaction.",
    recipient: () => RECIPIENT.evm, docs: "https://docs.0x.org/evm/0x-swap-api/guides/monetize-your-app-using-swap", needs: "ZEROX_API_KEY" },
  kyberswap: { name: "KyberSwap Aggregator API v1", kind: "transaction", chains: ["ethereum", "base", "arbitrum", "optimism", "polygon", "bsc", "avalanche", "linea"],
    fee: "feeAmount (bps, isInBps=true) + chargeFeeBy + feeReceiver on GET /routes; the KyberSwap router transfers the fee to the receiver inside the swap transaction. KyberSwap takes no share.",
    recipient: () => RECIPIENT.evm, docs: "https://docs.kyberswap.com/developer-guide/aggregator-api" },
  cow: { name: "CoW Protocol (intent order, EIP-712)", kind: "eip712-order", chains: ["ethereum", "base", "arbitrum", "polygon", "bsc", "avalanche", "linea"],
    fee: "appData metadata.partnerFee {volumeBps, recipient} (max 100 bps). CoW keeps 25% as its service fee (CIP-75) and pays the rest weekly on-chain to the recipient once accrued fees reach 0.001 WETH.",
    recipient: () => RECIPIENT.evm, docs: "https://docs.cow.fi/governance/fees/partner-fee" },
  relay: { name: "Relay (cross-chain and same-chain)", kind: "transaction-steps", chains: ["ethereum", "base", "arbitrum", "optimism", "polygon", "bsc", "avalanche", "linea", "solana"],
    fee: "appFees [{recipient, fee bps}] on POST /quote/v3; fees accrue as an off-chain USDC balance claimed with a signed message (claim gas is deducted from the claim).",
    recipient: () => RECIPIENT.ops, docs: "https://docs.relay.link/features/app-fees", needs: "RELAY_API_KEY" },
  lifi: { name: "LI.FI (cross-chain and same-chain)", kind: "transaction", chains: ["ethereum", "base", "arbitrum", "optimism", "polygon", "bsc", "avalanche", "linea", "solana"],
    fee: "integrator + fee (fraction of fromAmount); on EVM chains with FeeForwarder the fee is forwarded to the portal-configured wallet inside the transaction.",
    recipient: () => RECIPIENT.ops, docs: "https://docs.li.fi/introduction/integrating-lifi/monetizing-integration", needs: "LIFI_INTEGRATOR" },
  velora: { name: "Velora (ParaSwap) API v6.2", kind: "transaction", chains: ["ethereum", "base", "arbitrum", "optimism", "polygon", "bsc", "avalanche"],
    fee: "partner + partnerAddress + partnerFeeBps on /swap; the Augustus contract sends the fee to Velora's FeeClaimer inside the swap transaction, which credits 85% to the partner (Velora keeps 15%); the partner withdraws with a transaction from its own wallet.",
    recipient: () => RECIPIENT.ops, docs: "https://docs.velora.xyz/integrating-velora/integrating-velora-overview/fee-sharing" },
  debridge: { name: "deBridge DLN (cross-chain)", kind: "transaction", chains: ["ethereum", "base", "arbitrum", "optimism", "polygon", "bsc", "avalanche", "linea", "solana"],
    fee: "affiliateFeePercent + affiliateFeeRecipient on create-tx; on EVM the affiliate fee is transferred to the recipient when a solver claims the order.",
    recipient: () => RECIPIENT.evm, docs: "https://docs.debridge.com/home/monetization/affiliate-fees" },
  "near-intents": { name: "NEAR Intents 1Click (cross-chain incl. native BTC)", kind: "deposit-address", chains: ["ethereum", "base", "arbitrum", "optimism", "polygon", "bsc", "avalanche", "solana", "bitcoin"],
    fee: "appFees [{recipient, fee bps}] on the 1Click quote (all fees together capped at 500 bps), deducted from the input token and credited to the recipient's NEAR Intents account.",
    recipient: () => RECIPIENT.ops, docs: "https://docs.near-intents.org/integration/distribution-channels/1click-api/fee-config" },
  thorchain: { name: "THORChain (native cross-chain incl. BTC)", kind: "deposit-address", chains: ["ethereum", "base", "bsc", "avalanche", "bitcoin"],
    fee: "affiliate + affiliate_bps in the swap memo (all affiliates capped at 1,000 bps); paid in RUNE to the THOR address once past the outbound-fee threshold.",
    recipient: () => process.env.QSWAP_THOR_AFFILIATE?.trim() ?? null, docs: "https://dev.thorchain.org/affiliate-guide/affiliate-fee-guide.html", needs: "QSWAP_THOR_AFFILIATE" },
  jupiter: { name: "Jupiter Swap API v2 /build (Metis router)", kind: "solana-transaction", chains: ["solana"],
    fee: "platformFeeBps + feeAccount (a token account of the Tensorust wallet); the Jupiter program transfers the fee inside the swap instruction. Jupiter charges no swap fee on /build.",
    recipient: () => RECIPIENT.solana, docs: "https://developers.jup.ag/docs/swap/build" },
};

export const LIBRARY = {
  crate: "qstate", version: "0.1.0", crates_io: "https://crates.io/crates/qstate", source: "https://github.com/Mattbusel/qstate",
  facts: "Hybrid ML-DSA (FIPS 204) + SLH-DSA (FIPS 205) signatures, 51 suites, checked against NIST ACVP test vectors, fuzzed in CI, benchmarks published in the repository.",
};

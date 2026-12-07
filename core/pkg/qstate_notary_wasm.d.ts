/* tslint:disable */
/* eslint-disable */

/**
 * The default suite id, e.g. "ml-dsa-87+slh-dsa-shake-256f".
 */
export function default_suite(): string;

/**
 * Fingerprint (32 bytes) of an encoded public key.
 */
export function fingerprint(pk: Uint8Array): Uint8Array;

/**
 * Every suite id qstate supports, newline-separated.
 */
export function list_suites(): string;

/**
 * Encoded public key (qstate `HybridPublicKey::to_bytes`) for a 32-byte master seed.
 */
export function public_key(seed: Uint8Array, suite: string): Uint8Array;

/**
 * Suite id of an encoded public key.
 */
export function public_key_suite(pk: Uint8Array): string;

/**
 * Sign `msg` under FIPS context `ctx` (hedged, OS randomness). Returns `HybridSignature::to_bytes`.
 */
export function sign(seed: Uint8Array, suite: string, msg: Uint8Array, ctx: Uint8Array): Uint8Array;

/**
 * Suite id of an encoded signature.
 */
export function signature_suite(sig: Uint8Array): string;

/**
 * Human-readable suite name for a suite id ("" = default).
 */
export function suite_name(suite: string): string;

/**
 * Verify. Returns a bitmask: bit 0 = ML-DSA half verified (or correctly absent), bit 1 = SLH-DSA half verified
 * (or correctly absent). 3 = valid. Decoding errors are thrown.
 */
export function verify(pk: Uint8Array, msg: Uint8Array, ctx: Uint8Array, sig: Uint8Array): number;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly default_suite: () => [number, number];
    readonly fingerprint: (a: number, b: number) => [number, number, number, number];
    readonly list_suites: () => [number, number];
    readonly public_key: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly public_key_suite: (a: number, b: number) => [number, number, number, number];
    readonly sign: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number, number];
    readonly signature_suite: (a: number, b: number) => [number, number, number, number];
    readonly suite_name: (a: number, b: number) => [number, number, number, number];
    readonly verify: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number];
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;

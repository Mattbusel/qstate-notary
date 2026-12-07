// HTTP glue for the qstate swap REST endpoints (Vercel Functions, Web Request/Response).
import { CORS, json } from "../x402.js";
import { SwapError } from "./util.js";

export async function body(req) {
  if (req.method !== "POST") {
    const u = new URL(req.url);
    return Object.fromEntries(u.searchParams.entries());
  }
  const t = (await req.text()).trim();
  if (!t) return {};
  try { const b = JSON.parse(t); if (b && typeof b === "object" && !Array.isArray(b)) return b; } catch { /* fallthrough */ }
  throw new SwapError("Body must be a JSON object.");
}

export async function handle(fn) {
  try {
    const r = await fn();
    return json(r.body, r.status ?? 200);
  } catch (e) {
    if (e instanceof SwapError) return json({ error: e.message, ...(e.extra ?? {}), docs: "https://qstate.tensorust.com/api/swap" }, e.status ?? 400);
    console.error("swap:", e?.stack ?? e);
    return json({ error: `internal error: ${String(e?.message ?? e).slice(0, 300)}` }, 500);
  }
}

export const options = () => new Response(null, { status: 204, headers: CORS });

// POST /api/swap/policy: prepare (no signatures) or register a spending policy. GET /api/swap/policy?id=<policy_id>.
import { body, handle, options } from "../../lib/swap/http.js";
import { getPolicy, registerPolicy } from "../../lib/swap/policy.js";
import { SwapError } from "../../lib/swap/util.js";
export const POST = (req) => handle(async () => registerPolicy(await body(req)));
export const GET = (req) => handle(async () => {
  const id = new URL(req.url).searchParams.get("id");
  if (!id) throw new SwapError("GET /api/swap/policy?id=<policy_id>; POST a policy to register one");
  return { status: 200, body: await getPolicy(id) };
});
export const OPTIONS = options;

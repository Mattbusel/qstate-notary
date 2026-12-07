// Copy core/notary.mjs and the built WASM (core/pkg) into every consumer: the Vercel service and the Apify Actors.
import { cpSync, existsSync, mkdirSync, readdirSync } from "node:fs";
import { join } from "node:path";
const root = new URL("..", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
const targets = [join(root, "service", "lib")];
const actors = join(root, "actors");
if (existsSync(actors)) for (const a of readdirSync(actors)) targets.push(join(actors, a, "src"));
for (const t of targets) {
  mkdirSync(join(t, "pkg"), { recursive: true });
  cpSync(join(root, "core", "notary.mjs"), join(t, "notary.mjs"));
  for (const f of ["qstate_notary_wasm.js", "qstate_notary_wasm_bg.wasm"]) cpSync(join(root, "core", "pkg", f), join(t, "pkg", f));
  console.log("synced", t);
}

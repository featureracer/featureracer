import { chmodSync, mkdirSync } from "node:fs";
import { build } from "esbuild";

const targets = [
  { entry: "apps/cli/src/cli.ts", outfile: "dist/cli.js", executable: true },
  { entry: "apps/github-bot/src/action.ts", outfile: "dist/action/index.js", executable: false },
  { entry: "apps/github-bot/src/server-main.ts", outfile: "dist/bot/server.js", executable: false },
] as const;

mkdirSync("dist", { recursive: true });

for (const target of targets) {
  await build({
    entryPoints: [target.entry],
    platform: "node",
    format: "esm",
    target: "node24",
    bundle: true,
    outfile: target.outfile,
    charset: "utf8",
    legalComments: "none",
    banner: target.executable ? { js: "#!/usr/bin/env node" } : undefined,
  });
  if (target.executable) {
    chmodSync(target.outfile, 0o755);
  }
}

console.log("Built bundles:", targets.map((t) => t.outfile).join(", "));

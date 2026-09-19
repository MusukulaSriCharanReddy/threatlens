import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import esbuild from "esbuild";

const here = dirname(fileURLToPath(import.meta.url));
const { version } = JSON.parse(readFileSync(resolve(here, "../../package.json"), "utf8"));

await esbuild.build({
  entryPoints: [resolve(here, "src/index.ts")],
  outfile: resolve(here, "dist/index.js"),
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node22",
  sourcemap: true,
  packages: "bundle",
  define: { __THREATLENS_VERSION__: JSON.stringify(version) },
  // Some CommonJS deps (express) call require() at runtime.
  banner: { js: "import { createRequire as __tl_createRequire } from 'node:module'; const require = __tl_createRequire(import.meta.url);" },
  logLevel: "warning"
});

console.log(`[threatlens] server bundle built → packages/server/dist/index.js (v${version})`);

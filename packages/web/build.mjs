// Builds the web console into a self-contained dist/ that the server serves at `/`:
//   dist/index.html, dist/app.js (+ map), dist/app.css, dist/fonts/*.woff2
// Usage: node build.mjs [--watch]
import esbuild from "esbuild";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const outdir = path.join(here, "dist");
const watch = process.argv.includes("--watch");
const require = createRequire(import.meta.url);

const FONTS = [
  "@fontsource-variable/plus-jakarta-sans/files/plus-jakarta-sans-latin-wght-normal.woff2",
  "@fontsource-variable/plus-jakarta-sans/files/plus-jakarta-sans-latin-ext-wght-normal.woff2",
  "@fontsource/ibm-plex-mono/files/ibm-plex-mono-latin-400-normal.woff2",
  "@fontsource/ibm-plex-mono/files/ibm-plex-mono-latin-500-normal.woff2"
];

const coreSrc = path.resolve(here, "../core/src");

/**
 * @threatlens/core's index re-exports zod schemas and tldts helpers that the
 * console doesn't need at runtime. Marking core modules side-effect free lets
 * esbuild drop the unused ones (and with them zod and tldts) from the bundle.
 */
const coreTreeShaking = {
  name: "core-tree-shaking",
  setup(build) {
    build.onResolve({ filter: /^@threatlens\/core$/ }, () => ({ path: path.join(coreSrc, "index.ts"), sideEffects: false }));
    build.onResolve({ filter: /^\.\.?\// }, args => {
      if (!args.importer.startsWith(coreSrc)) return undefined;
      const resolved = path.resolve(path.dirname(args.importer), args.path.replace(/\.js$/, ".ts"));
      return fs.existsSync(resolved) ? { path: resolved, sideEffects: false } : undefined;
    });
  }
};

function copyStatic() {
  fs.mkdirSync(path.join(outdir, "fonts"), { recursive: true });
  fs.copyFileSync(path.join(here, "index.html"), path.join(outdir, "index.html"));
  for (const spec of FONTS) {
    const src = require.resolve(spec);
    fs.copyFileSync(src, path.join(outdir, "fonts", path.basename(src)));
  }
}

const copyStaticPlugin = {
  name: "copy-static",
  setup(build) {
    build.onEnd(result => {
      if (result.errors.length === 0) copyStatic();
    });
  }
};

const options = {
  entryPoints: [path.join(here, "src/app.ts"), path.join(here, "src/app.css")],
  outdir,
  entryNames: "[name]",
  bundle: true,
  format: "esm",
  target: ["es2022", "chrome110", "firefox115", "safari16"],
  platform: "browser",
  sourcemap: true,
  minify: !watch,
  legalComments: "none",
  // Font URLs in app.css point at files copied into dist/fonts, not at modules.
  external: ["fonts/*"],
  logLevel: "info",
  plugins: [coreTreeShaking, copyStaticPlugin]
};

fs.rmSync(outdir, { recursive: true, force: true });
fs.mkdirSync(outdir, { recursive: true });

if (watch) {
  const ctx = await esbuild.context(options);
  await ctx.watch();
  // index.html isn't part of the module graph; re-copy it when it changes.
  fs.watch(path.join(here, "index.html"), () => copyStatic());
  console.log("[web] watching for changes...");
} else {
  await esbuild.build(options);
  console.log(`[web] built ${path.relative(process.cwd(), outdir) || "dist"}`);
}

// Builds the ThreatLens Chrome extension into dist/.
//   node build.mjs          bundle background, content script and side panel
//   node build.mjs --zip    ...then package threatlens-extension.zip for the Chrome Web Store
//   node build.mjs --dev    unminified, with inline source maps
import esbuild from "esbuild";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateRawSync, deflateSync } from "node:zlib";

const root = dirname(fileURLToPath(import.meta.url));
const args = new Set(process.argv.slice(2));
const dev = args.has("--dev");

/* ------------------------------------------------------------------ */
/* Bundles                                                             */
/* ------------------------------------------------------------------ */

const entries = [
  { name: "background", format: "esm" },
  { name: "content", format: "iife" },
  { name: "sidepanel", format: "esm" }
];

/**
 * @threatlens/core is a barrel that also exports zod schemas the extension
 * never uses. Marking its modules side-effect free lets esbuild drop them.
 */
const coreTreeShaking = {
  name: "core-tree-shaking",
  setup(build) {
    const coreSrc = resolve(root, "../core/src");
    build.onResolve({ filter: /.*/ }, args => {
      if (args.pluginData?.skip) return undefined;
      const fromCore = args.importer.startsWith(coreSrc);
      if (args.path !== "@threatlens/core" && !(fromCore && args.path.startsWith("."))) return undefined;
      return build.resolve(args.path, { kind: args.kind, resolveDir: args.resolveDir, pluginData: { skip: true } }).then(result =>
        result.errors.length ? result : { ...result, sideEffects: false }
      );
    });
  }
};

async function bundle() {
  rmSync(resolve(root, "dist"), { recursive: true, force: true });
  await Promise.all(
    entries.map(({ name, format }) =>
      esbuild.build({
        entryPoints: [resolve(root, `src/${name}.ts`)],
        outfile: resolve(root, `dist/${name}.js`),
        bundle: true,
        format,
        platform: "browser",
        target: "chrome116",
        minify: !dev,
        sourcemap: dev ? "inline" : false,
        legalComments: "none",
        logLevel: "warning",
        plugins: [coreTreeShaking]
      })
    )
  );
}

/* ------------------------------------------------------------------ */
/* Icons: generated PNGs (shield on a dark tile), no image deps         */
/* ------------------------------------------------------------------ */

const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});

function crc32(buf) {
  let c = 0xffffffff;
  for (const byte of buf) c = CRC_TABLE[(c ^ byte) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, "ascii"), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body));
  return Buffer.concat([len, body, crc]);
}

function encodePng(size, rgba) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  const raw = Buffer.alloc(size * (size * 4 + 1));
  for (let y = 0; y < size; y++) {
    raw[y * (size * 4 + 1)] = 0; // filter: none
    rgba.copy(raw, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4);
  }
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", deflateSync(raw)),
    pngChunk("IEND", Buffer.alloc(0))
  ]);
}

/** Coverage-based shape test in unit coordinates (0..1). Returns [r,g,b,a] or null. */
function shade(x, y) {
  const tile = [15, 20, 31]; // --bg-card
  const shield = [16, 185, 129]; // --color-safe
  const r = 0.2; // tile corner radius
  const cx = Math.min(Math.max(x, r), 1 - r);
  const cy = Math.min(Math.max(y, r), 1 - r);
  if ((x - cx) ** 2 + (y - cy) ** 2 > r * r) return null;
  // Shield: flat top, straight sides, then tapering to a point.
  const dx = Math.abs(x - 0.5);
  const top = 0.2;
  const shoulder = 0.52;
  const tip = 0.84;
  let half = 0;
  if (y >= top && y <= shoulder) half = 0.3 - (y - top) * 0.05;
  else if (y > shoulder && y <= tip) half = (0.3 - (shoulder - top) * 0.05) * Math.sqrt(1 - ((y - shoulder) / (tip - shoulder)) ** 2);
  return dx <= half ? shield : tile;
}

const SUPERSAMPLE = 4;

/** Averages the shape colour over a SUPERSAMPLE x SUPERSAMPLE grid inside one pixel. */
function samplePixel(px, py, size) {
  const ss = SUPERSAMPLE;
  const sum = [0, 0, 0, 0];
  for (let n = 0; n < ss * ss; n++) {
    const sx = n % ss;
    const sy = Math.floor(n / ss);
    const c = shade((px + (sx + 0.5) / ss) / size, (py + (sy + 0.5) / ss) / size);
    if (!c) continue;
    sum[0] += c[0];
    sum[1] += c[1];
    sum[2] += c[2];
    sum[3]++;
  }
  const [r, g, b, a] = sum;
  const rgb = a ? [Math.round(r / a), Math.round(g / a), Math.round(b / a)] : [0, 0, 0];
  return [...rgb, Math.round((a / (ss * ss)) * 255)];
}

function renderIcon(size) {
  const out = Buffer.alloc(size * size * 4);
  for (let p = 0; p < size * size; p++) {
    const rgba = samplePixel(p % size, Math.floor(p / size), size);
    out.set(rgba, p * 4);
  }
  return encodePng(size, out);
}

function ensureIcons() {
  const dir = resolve(root, "icons");
  mkdirSync(dir, { recursive: true });
  for (const size of [16, 32, 48, 128]) {
    const file = join(dir, `icon${size}.png`);
    if (!existsSync(file)) writeFileSync(file, renderIcon(size));
  }
}

/* ------------------------------------------------------------------ */
/* Zip (store + deflate, no dependencies)                              */
/* ------------------------------------------------------------------ */

function dosDateTime(date) {
  const time = (date.getHours() << 11) | (date.getMinutes() << 5) | Math.floor(date.getSeconds() / 2);
  const day = ((date.getFullYear() - 1980) << 9) | ((date.getMonth() + 1) << 5) | date.getDate();
  return { time, day };
}

function writeZip(outFile, files) {
  const { time, day } = dosDateTime(new Date());
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const { name, data } of files) {
    const nameBuf = Buffer.from(name, "utf8");
    const compressed = deflateRawSync(data, { level: 9 });
    const useDeflate = compressed.length < data.length;
    const payload = useDeflate ? compressed : data;
    const crc = crc32(data);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4); // version needed
    local.writeUInt16LE(0x0800, 6); // UTF-8 names
    local.writeUInt16LE(useDeflate ? 8 : 0, 8);
    local.writeUInt16LE(time, 10);
    local.writeUInt16LE(day, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(payload.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    locals.push(local, nameBuf, payload);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4); // version made by
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(useDeflate ? 8 : 0, 10);
    central.writeUInt16LE(time, 12);
    central.writeUInt16LE(day, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(payload.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, nameBuf);

    offset += local.length + nameBuf.length + payload.length;
  }
  const centralBuf = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(centralBuf.length, 12);
  end.writeUInt32LE(offset, 16);
  writeFileSync(outFile, Buffer.concat([...locals, centralBuf, end]));
}

function packageZip() {
  const names = ["manifest.json", "sidepanel.html", "sidepanel.css"];
  for (const dir of ["dist", "icons"]) {
    const abs = resolve(root, dir);
    if (!existsSync(abs)) continue;
    for (const file of readdirSync(abs).sort()) {
      if (dir === "dist" && !file.endsWith(".js")) continue;
      if (dir === "icons" && !file.endsWith(".png")) continue;
      names.push(`${dir}/${file}`);
    }
  }
  const outFile = resolve(root, "threatlens-extension.zip");
  writeZip(outFile, names.map(name => ({ name, data: readFileSync(resolve(root, name)) })));
  console.log(`[extension] packaged ${relative(process.cwd(), outFile)} (${names.length} files)`);
}

/* ------------------------------------------------------------------ */

try {
  ensureIcons();
  await bundle();
  console.log(`[extension] built dist/ (${dev ? "dev" : "minified"})`);
  if (args.has("--zip")) packageZip();
} catch (error) {
  console.error("[extension] build failed:", error);
  process.exit(1);
}

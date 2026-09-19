/** Replaced at build time by esbuild `define`; falls back for tsx/dev. */
declare const __THREATLENS_VERSION__: string | undefined;

export const VERSION: string = typeof __THREATLENS_VERSION__ === "string" ? __THREATLENS_VERSION__ : "dev";

import type { ServerInfo } from "@threatlens/core";

/** Server facts shared across views. Null until /api/info has answered. */
let serverInfo: ServerInfo | null = null;
const listeners = new Set<(info: ServerInfo | null) => void>();

export function getServerInfo(): ServerInfo | null {
  return serverInfo;
}

export function setServerInfo(info: ServerInfo | null): void {
  serverInfo = info;
  for (const fn of listeners) fn(info);
}

export function onServerInfo(fn: (info: ServerInfo | null) => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

/** Fallbacks matching the core schema, used until the server reports its limits. */
export const DEFAULT_LIMITS = { maxUrlLength: 2048, maxMessageLength: 20_000 };

export type Cleanup = () => void;

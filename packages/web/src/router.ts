import type { Verdict } from "@threatlens/core";

export type Route =
  | { name: "analyze"; prefillUrl: string | null }
  | { name: "report"; id: string }
  | { name: "history"; q: string; verdict: Verdict | null; page: number }
  | { name: "not_found" };

const VERDICTS: readonly Verdict[] = ["dangerous", "suspicious", "low_risk", "inconclusive"];

export function parseRoute(hash: string): Route {
  const raw = hash.replace(/^#/, "");
  const [pathPart = "", queryPart = ""] = raw.split("?", 2);
  const path = pathPart.replace(/\/+$/, "") || "/";
  const params = new URLSearchParams(queryPart);

  if (path === "/" || path === "") {
    return { name: "analyze", prefillUrl: params.get("url") };
  }
  const report = /^\/analysis\/([A-Za-z0-9_-]{1,128})$/.exec(path);
  if (report?.[1]) return { name: "report", id: report[1] };
  if (path === "/history") {
    const v = params.get("verdict");
    const page = Number.parseInt(params.get("page") ?? "1", 10);
    return {
      name: "history",
      q: params.get("q") ?? "",
      verdict: v && (VERDICTS as readonly string[]).includes(v) ? (v as Verdict) : null,
      page: Number.isFinite(page) && page > 0 ? page : 1
    };
  }
  return { name: "not_found" };
}

export function historyHash(q: string, verdict: Verdict | null, page: number): string {
  const params = new URLSearchParams();
  if (q) params.set("q", q);
  if (verdict) params.set("verdict", verdict);
  if (page > 1) params.set("page", String(page));
  const qs = params.toString();
  return `#/history${qs ? `?${qs}` : ""}`;
}

export function reportHash(id: string): string {
  return `#/analysis/${encodeURIComponent(id)}`;
}

export function navigate(hash: string): void {
  if (location.hash === hash) window.dispatchEvent(new HashChangeEvent("hashchange"));
  else location.hash = hash;
}

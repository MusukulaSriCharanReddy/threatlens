import type { NextFunction, Request, Response } from "express";

/** An error with an HTTP status and a stable, user-facing code. */
export class HttpError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

export const notFound = (message = "Analysis not found.") => new HttpError(404, "not_found", message);

/** Body-parser failures mapped to friendly API errors. */
const BODY_ERRORS: Record<string, [number, string, string]> = {
  "entity.too.large": [413, "payload_too_large", "Request body is too large."],
  "entity.parse.failed": [400, "invalid_json", "Request body is not valid JSON."]
};

/** Final error handler: known errors become `{ error: { code, message } }`, anything else a generic 500. */
export function errorHandler(err: unknown, _req: Request, res: Response, _next: NextFunction): void {
  if (err instanceof HttpError) {
    res.status(err.status).json({ error: { code: err.code, message: err.message } });
    return;
  }
  const known = BODY_ERRORS[(err as { type?: string })?.type ?? ""];
  if (known) {
    const [status, code, message] = known;
    res.status(status).json({ error: { code, message } });
    return;
  }
  console.error("[threatlens] unhandled error:", err);
  res.status(500).json({ error: { code: "internal_error", message: "Something went wrong on the server." } });
}

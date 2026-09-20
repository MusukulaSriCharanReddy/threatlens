// Development runner: rebuilds the web UI on change and restarts the server on change.
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";

const children = [];
function run(cmd, args) {
  const child = spawn(cmd, args, { stdio: "inherit", shell: process.platform === "win32" });
  children.push(child);
  child.on("exit", code => {
    if (code && code !== 0) shutdown(code);
  });
  return child;
}
function shutdown(code = 0) {
  for (const c of children) c.kill();
  process.exit(code);
}
process.on("SIGINT", () => shutdown());
process.on("SIGTERM", () => shutdown());

const envFile = existsSync(".env") ? ["--env-file=.env"] : [];
run("node", ["packages/web/build.mjs", "--watch"]);
run("npx", ["tsx", "watch", ...envFile, "packages/server/src/index.ts"]);

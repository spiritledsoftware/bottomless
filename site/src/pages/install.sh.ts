import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { APIRoute } from "astro";

export const GET: APIRoute = () => {
  const scriptPath = resolve(process.cwd(), "..", "install.sh");
  const body = readFileSync(scriptPath, "utf8");
  return new Response(body, {
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
};

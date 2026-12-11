import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { APIRoute } from "astro";

export const GET: APIRoute = () => {
  const skillPath = resolve(process.cwd(), "..", "skills", "install-bottomless", "SKILL.md");
  const body = readFileSync(skillPath, "utf8");
  return new Response(body, {
    headers: { "Content-Type": "text/markdown; charset=utf-8" },
  });
};

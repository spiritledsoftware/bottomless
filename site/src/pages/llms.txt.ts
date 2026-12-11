import type { APIRoute } from "astro";
import { docUrl, getOrderedDocs } from "../lib/docs-order";
import { PROD_URL, REPO_URL } from "../lib/site";

export const GET: APIRoute = async () => {
  const entries = await getOrderedDocs();

  const lines = [
    "# bottomless",
    "",
    "> Local-first, object-storage-backed virtual filesystem in Rust for macOS and Linux with NVMe-speed SQLite metadata, client-side XChaCha20-Poly1305 encryption, FastCDC Pack coalescing, and a bounded LRU Local Cache.",
    "",
    `- Website: ${PROD_URL}/`,
    `- Full documentation corpus: ${PROD_URL}/llms-full.txt`,
    `- Agent install skill: ${PROD_URL}/install-bottomless/SKILL.md`,
    `- Shell installer: ${PROD_URL}/install.sh`,
    `- Repository: ${REPO_URL}`,
    "",
    "## Documentation",
    "",
    ...entries.map((entry) => {
      const desc = entry.data.description ? `: ${entry.data.description}` : "";
      return `- [${entry.data.title}](${docUrl(entry.id)})${desc}`;
    }),
    "",
  ];

  return new Response(lines.join("\n"), {
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
};

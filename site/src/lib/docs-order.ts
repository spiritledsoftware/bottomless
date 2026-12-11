import { getCollection } from "astro:content";
import { PROD_URL } from "./site";

export const DOCS_ORDER = [
  "docs",
  "docs/installation",
  "docs/quickstart",
  "docs/concepts/architecture",
  "docs/concepts/encryption-and-keys",
  "docs/concepts/cache-pin-and-eviction",
  "docs/concepts/leases-replication-and-restore",
  "docs/storage",
  "docs/storage/s3-compatible",
  "docs/storage/google-drive",
  "docs/guides/daemon-and-services",
  "docs/guides/macos-and-linux",
  "docs/guides/maintenance-and-recovery",
  "docs/reference/cli",
  "docs/reference/configuration",
  "docs/reference/glossary",
  "docs/internals",
] as const;

export function docUrl(id: string): string {
  const normalized = id.replace(/\/index$/, "");
  return `${PROD_URL}/${normalized}/`;
}

export async function getOrderedDocs() {
  const entries = await getCollection("docs");
  return entries.sort((a, b) => {
    const aNorm = a.id.replace(/\/index$/, "");
    const bNorm = b.id.replace(/\/index$/, "");
    const aIdx = DOCS_ORDER.indexOf(aNorm as (typeof DOCS_ORDER)[number]);
    const bIdx = DOCS_ORDER.indexOf(bNorm as (typeof DOCS_ORDER)[number]);
    const diff = (aIdx === -1 ? 999 : aIdx) - (bIdx === -1 ? 999 : bIdx);
    return diff !== 0 ? diff : a.id.localeCompare(b.id);
  });
}

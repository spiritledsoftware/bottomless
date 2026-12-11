import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const siteDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const distDir = resolve(siteDir, "dist");
const rootInstall = resolve(siteDir, "..", "install.sh");
const PROD_URL = "https://bottomless.spiritledsoftware.com";

for (const rel of [
  "index.html",
  "404.html",
  "docs/index.html",
  "docs/installation/index.html",
  "docs/quickstart/index.html",
  "docs/concepts/architecture/index.html",
  "docs/concepts/encryption-and-keys/index.html",
  "docs/concepts/cache-pin-and-eviction/index.html",
  "docs/concepts/leases-replication-and-restore/index.html",
  "docs/storage/index.html",
  "docs/storage/s3-compatible/index.html",
  "docs/storage/google-drive/index.html",
  "docs/guides/daemon-and-services/index.html",
  "docs/guides/macos-and-linux/index.html",
  "docs/guides/maintenance-and-recovery/index.html",
  "docs/reference/cli/index.html",
  "docs/reference/configuration/index.html",
  "docs/reference/glossary/index.html",
  "docs/internals/index.html",
  "install.sh",
  "llms.txt",
  "llms-full.txt",
  "robots.txt",
  "sitemap-index.xml",
  "sitemap-0.xml",
  "favicon.svg",
  "apple-touch-icon.png",
  "og-image.png",
  "brand/bottomless-icon.png",
  "plates/hero-strata-light.webp",
  "plates/hero-strata-light.png",
  "plates/hero-strata-dark.webp",
  "plates/hero-strata-dark.png",
  "_headers",
]) {
  assert.ok(existsSync(resolve(distDir, rel)), `Missing built artifact: ${rel}`);
}

const rootScript = readFileSync(rootInstall, "utf8");
const builtScript = readFileSync(resolve(distDir, "install.sh"), "utf8");
assert.equal(builtScript, rootScript, "dist/install.sh must match root install.sh byte-for-byte");

const indexHtml = readFileSync(resolve(distDir, "index.html"), "utf8");
assert.ok(
  indexHtml.includes(`curl -fsSL ${PROD_URL}/install.sh | bash`),
  "Landing page hero must include the install.sh command",
);
assert.ok(
  indexHtml.includes("brew install spiritledsoftware/tap/bottomless"),
  "Landing page hero must include the Homebrew install command",
);
assert.ok(
  indexHtml.includes("cargo install --git https://github.com/spiritledsoftware/bottomless bottomless-cli"),
  "Landing page hero must include the Cargo source install command",
);
assert.ok(
  indexHtml.includes(`<link rel="canonical" href="${PROD_URL}/"`) &&
    indexHtml.includes('<link rel="alternate" type="text/plain" title="llms.txt" href="/llms.txt"') &&
    indexHtml.includes('"@type":"SoftwareApplication"') &&
    indexHtml.includes('"@type":"FAQPage"'),
  "Landing page must include canonical link, llms.txt alternate link, and SoftwareApplication + FAQPage JSON-LD",
);

// Verify canonical GLOSSARY.md compliance and zero em-dashes on landing page text.
const indexText = indexHtml
  .replace(/<script[\s\S]*?<\/script>/gi, " ")
  .replace(/<style[\s\S]*?<\/style>/gi, " ")
  .replace(/<[^>]+>/g, " ")
  .replace(/\s+/g, " ");

assert.ok(!indexText.includes("—") && !indexText.includes("&mdash;"), "Landing page must not contain em-dashes");

const bodyOnlyHtml = indexHtml
  .replace(/<script[\s\S]*?<\/script>/gi, " ")
  .replace(/<style[\s\S]*?<\/style>/gi, " ")
  .replace(/<pre[\s\S]*?<\/pre>/gi, " ");
const gluedInlineMatches = [
  ...bodyOnlyHtml.matchAll(/[A-Za-z0-9]<(?:a|code|strong)\b/g),
  ...bodyOnlyHtml.matchAll(/<\/(?:a|code|strong)>[A-Za-z]/g),
];
assert.equal(
  gluedInlineMatches.length,
  0,
  `Landing page must not strip whitespace around inline tags (found: ${gluedInlineMatches.map((m) => m[0]).join(", ")})`,
);

for (const forbidden of [
  /\bpackfiles?\b/i,
  /\bdisk caches?\b/i,
  /\bstaging files?\b/i,
  /\bpending blocks?\b/i,
  /\btiny files?\b/i,
  /\bembedded blobs?\b/i,
  /\bkeep-local\b/i,
  /\bownership tokens?\b/i,
]) {
  assert.ok(
    !forbidden.test(indexText),
    `Landing page contains forbidden GLOSSARY.md _Avoid_ term matching ${forbidden}`,
  );
}

// Enforce flat-surface and dedicated dark-token rules across site/src/.
function walkFiles(dir, pattern, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = resolve(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, pattern, out);
    } else if (pattern.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}
function stripCssAndHtmlComments(src) {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/<!--[\s\S]*?-->/g, "");
}
for (const file of walkFiles(resolve(siteDir, "src"), /\.(css|astro)$/)) {
  const src = stripCssAndHtmlComments(readFileSync(file, "utf8"));
  assert.ok(
    !/(?<![-\w])box-shadow\s*:(?!\s*none\s*(?:!important\s*)?(?:;|}))/i.test(src),
    `Flat-surface rule violated: non-none box-shadow found in ${file}`,
  );
  assert.ok(
    !/(?<![-\w])backdrop-filter\s*:(?!\s*none\s*(?:!important\s*)?(?:;|}))/i.test(src),
    `Flat-surface rule violated: non-none backdrop-filter found in ${file}`,
  );
  assert.ok(
    !/(?<![-\w])filter\s*:[^;{}]*\binvert\(/i.test(src),
    `Dedicated dark-token rule violated: filter invert() found in ${file}`,
  );
}

const llmsTxt = readFileSync(resolve(distDir, "llms.txt"), "utf8");
assert.ok(llmsTxt.includes(`${PROD_URL}/install.sh`), "llms.txt missing install.sh");
assert.ok(llmsTxt.includes(`${PROD_URL}/docs/quickstart/`), "llms.txt missing quickstart");
assert.ok(llmsTxt.includes(`${PROD_URL}/docs/reference/cli/`), "llms.txt missing CLI reference");

const llmsFull = readFileSync(resolve(distDir, "llms-full.txt"), "utf8");
assert.ok(llmsFull.length > 15_000, "llms-full.txt unexpectedly short");
assert.ok(llmsFull.includes("bottomless init"), "llms-full.txt missing CLI docs");

const robotsTxt = readFileSync(resolve(distDir, "robots.txt"), "utf8");
assert.ok(
  robotsTxt.includes("Allow: /") && robotsTxt.includes(`Sitemap: ${PROD_URL}/sitemap-index.xml`),
  "Production robots.txt must allow indexing and reference sitemap-index.xml",
);

const sitemapIndex = readFileSync(resolve(distDir, "sitemap-index.xml"), "utf8");
assert.ok(
  sitemapIndex.includes(`<loc>${PROD_URL}/sitemap-0.xml</loc>`),
  `sitemap-index.xml must reference ${PROD_URL}/sitemap-0.xml`,
);

const sitemap0 = readFileSync(resolve(distDir, "sitemap-0.xml"), "utf8");
assert.ok(!sitemap0.includes("http://bottomless."), "sitemap-0.xml must only emit HTTPS URLs");
assert.ok(!sitemap0.includes("/404"), "sitemap-0.xml must not include the 404 page");
const sitemapLocs = new Set([...sitemap0.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]));
assert.ok(sitemapLocs.has(`${PROD_URL}/`), "sitemap-0.xml must include landing page");

const docsRoot = resolve(siteDir, "src/content/docs");
for (const file of walkFiles(docsRoot, /\.(md|mdx)$/)) {
  const rel = file
    .slice(docsRoot.length + 1)
    .replace(/\\/g, "/")
    .replace(/(?:\/|^)index\.(md|mdx)$/, "")
    .replace(/\.(md|mdx)$/, "");
  const docUrl = `${PROD_URL}/${rel ? `${rel}/` : ""}`;
  assert.ok(sitemapLocs.has(docUrl), `sitemap-0.xml missing doc route: ${docUrl}`);
}

const docsIndexHtml = readFileSync(resolve(distDir, "docs/index.html"), "utf8");
assert.ok(
  !indexHtml.includes('name="robots" content="noindex') &&
    !docsIndexHtml.includes('name="robots" content="noindex'),
  "Production HTML pages must not emit noindex robots meta tags",
);

console.log(
  "verify-dist: all static artifacts, brand/plate assets, install.sh parity, GLOSSARY invariants, robots.txt, sitemap, and llms endpoints verified.",
);

import { readFileSync } from "node:fs";
import * as Alchemy from "alchemy";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";

const ZONE_NAME = "spiritledsoftware.com";
const PROD_DOMAIN = `bottomless.${ZONE_NAME}`;
const PR_STAGE_RE = /^pr-\d+$/;
const BASE_HEADERS = readFileSync(new URL("./public/_headers", import.meta.url), "utf8").trimEnd();
const PREVIEW_HEADERS = `${BASE_HEADERS}\n\n/*\n  X-Robots-Tag: noindex, nofollow\n`;

export default Alchemy.Stack(
  "bottomless-site",
  {
    providers: Cloudflare.providers(),
    state: Cloudflare.state(),
  },
  Effect.gen(function* () {
    const stage = yield* Alchemy.Stage;
    const isProd = stage === "prod" || stage === "production";
    const isPrPreview = PR_STAGE_RE.test(stage);
    // Single-level subdomain under spiritledsoftware.com so Cloudflare Universal SSL
    // covers PR preview hostnames automatically without Advanced Certificate Manager.
    const previewDomain = isPrPreview ? `bottomless-${stage}.${ZONE_NAME}` : undefined;
    const siteUrl = isProd
      ? `https://${PROD_DOMAIN}`
      : previewDomain
        ? `https://${previewDomain}`
        : `https://bottomless-${stage}.${ZONE_NAME}`;

    const site = yield* Cloudflare.Website.Astro("Website", {
      name: isProd ? "bottomless-site" : `bottomless-site-${stage}`,
      rootDir: ".",
      sessionKVBindingName: false,
      prerenderEnvironment: "node",
      assets: {
        notFoundHandling: "404-page",
        ...(!isProd ? { headers: PREVIEW_HEADERS } : {}),
      },
      domain: isProd
        ? {
            name: PROD_DOMAIN,
            zoneName: ZONE_NAME,
          }
        : previewDomain
          ? {
              name: previewDomain,
              zoneName: ZONE_NAME,
            }
          : undefined,
      astro: {
        output: "static",
        site: siteUrl,
      },
      memo: {
        include: [
          "src/**",
          "public/**",
          "astro.config.mjs",
          "package.json",
          "pnpm-lock.yaml",
          "pnpm-workspace.yaml",
        ],
        workspaces: [
          {
            cwd: "..",
            include: ["install.sh"],
            exclude: ["*/"],
          },
          {
            cwd: "../skills/install-bottomless",
            include: ["SKILL.md"],
            exclude: ["*/"],
          },
        ],
      },
    });

    return {
      url: site.url,
    };
  }),
);

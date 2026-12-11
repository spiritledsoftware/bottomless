import type { APIRoute } from "astro";
import { isProdSite, PROD_URL } from "../lib/site";

export const GET: APIRoute = ({ site }) => {
  const body = isProdSite(site)
    ? `User-agent: *\nAllow: /\nSitemap: ${PROD_URL}/sitemap-index.xml\n`
    : "User-agent: *\nAllow: /\n";

  return new Response(body, {
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
    },
  });
};

import { defineConfig } from "astro/config";
import starlight from "@astrojs/starlight";

export default defineConfig({
  site: "https://bottomless.spiritledsoftware.com",
  output: "static",
  integrations: [
    starlight({
      title: "bottomless",
      description:
        "Local-first, object-storage-backed virtual filesystem in Rust for macOS and Linux with NVMe-speed metadata, client-side XChaCha20-Poly1305 encryption, and a bounded LRU Local Cache.",
      favicon: "/favicon.svg",
      disable404Route: true,
      logo: {
        src: "./src/assets/bottomless-mark.svg",
        alt: "bottomless",
      },
      social: [
        {
          icon: "github",
          label: "GitHub",
          href: "https://github.com/spiritledsoftware/bottomless",
        },
      ],
      editLink: {
        baseUrl: "https://github.com/spiritledsoftware/bottomless/edit/main/site/",
      },
      customCss: [
        "./src/styles/fonts.css",
        "./src/styles/tokens.css",
        "./src/styles/starlight-theme.css",
      ],
      components: {
        Head: "./src/components/starlight/Head.astro",
        SiteTitle: "./src/components/starlight/SiteTitle.astro",
        PageTitle: "./src/components/starlight/PageTitle.astro",
      },
      head: [
        {
          tag: "meta",
          attrs: {
            property: "og:image",
            content: "https://bottomless.spiritledsoftware.com/og-image.png",
          },
        },
        {
          tag: "meta",
          attrs: { name: "twitter:card", content: "summary_large_image" },
        },
        {
          tag: "meta",
          attrs: {
            name: "twitter:image",
            content: "https://bottomless.spiritledsoftware.com/og-image.png",
          },
        },
      ],
      sidebar: [
        {
          label: "Get Started",
          items: [
            { label: "Overview", slug: "docs" },
            { label: "Installation", slug: "docs/installation" },
            { label: "Quickstart", slug: "docs/quickstart" },
          ],
        },
        {
          label: "Core Concepts",
          items: [
            { label: "Architecture & Storage Tiers", slug: "docs/concepts/architecture" },
            { label: "Encryption & Keys", slug: "docs/concepts/encryption-and-keys" },
            { label: "Local Cache, Pin & Eviction", slug: "docs/concepts/cache-pin-and-eviction" },
            { label: "Leases, Replication & Restore", slug: "docs/concepts/leases-replication-and-restore" },
          ],
        },
        {
          label: "Storage Providers",
          items: [
            { label: "Provider Comparison", slug: "docs/storage" },
            { label: "S3, R2, B2 & MinIO", slug: "docs/storage/s3-compatible" },
            { label: "Google Drive", slug: "docs/storage/google-drive" },
          ],
        },
        {
          label: "Guides",
          items: [
            { label: "Daemon & Service Templates", slug: "docs/guides/daemon-and-services" },
            { label: "macOS & Linux Setup", slug: "docs/guides/macos-and-linux" },
            { label: "GC, Verification & Recovery", slug: "docs/guides/maintenance-and-recovery" },
          ],
        },
        {
          label: "Reference",
          items: [
            { label: "CLI Reference", slug: "docs/reference/cli" },
            { label: "Configuration Reference", slug: "docs/reference/configuration" },
            { label: "Glossary", slug: "docs/reference/glossary" },
          ],
        },
        {
          label: "Internals",
          items: [
            { label: "Design & ADRs", slug: "docs/internals" },
          ],
        },
      ],
    }),
  ],
});

// @ts-check
import { readFileSync } from "node:fs";
import { defineConfig } from "astro/config";
import starlight from "@astrojs/starlight";

const repo = process.env.PUBLIC_REPO_URL ?? "https://github.com/carlasama/agent-firewall";
const cedarGrammar = JSON.parse(readFileSync(new URL("./src/cedar.tmLanguage.json", import.meta.url), "utf8"));

export default defineConfig({
  // Keep source whitespace: compression drops the space where a line of text
  // wraps before an element or expression ("against <code>Cedar</code>").
  compressHTML: false,
  // Set SITE_URL when deploying so canonical URLs and the sitemap are absolute.
  site: process.env.SITE_URL,
  // Set BASE_PATH when the site is served under a sub-path, as on GitHub
  // Pages (/agent-firewall).
  base: process.env.BASE_PATH || undefined,
  integrations: [
    starlight({
      title: "Agent Firewall",
      description:
        "An MCP proxy that checks every tool call an AI agent makes against Cedar policies, outside the model.",
      social: [{ icon: "github", label: "Source on GitHub", href: repo }],
      customCss: ["./src/styles/fonts.css", "./src/styles/tokens.css", "./src/styles/starlight.css"],
      components: {
        SiteTitle: "./src/components/starlight/SiteTitle.astro",
      },
      expressiveCode: {
        themes: ["github-dark", "github-light"],
        shiki: { langs: [cedarGrammar] },
        styleOverrides: {
          borderRadius: "0",
          borderWidth: "2px",
          borderColor: "var(--rule)",
          codeFontFamily: "var(--font-mono)",
          uiFontFamily: "var(--font-mono)",
          frames: { shadowColor: "transparent" },
        },
      },
      sidebar: [
        {
          label: "Start",
          items: [
            { label: "Overview", slug: "docs" },
            { label: "Quick start", slug: "docs/quick-start" },
          ],
        },
        {
          label: "How it works",
          items: [
            { label: "How a call is decided", slug: "docs/how-it-works" },
            { label: "Policies", slug: "docs/policies" },
            { label: "Taint tracking", slug: "docs/taint" },
            { label: "Budget and approval", slug: "docs/budget-approval" },
            { label: "Audit and metrics", slug: "docs/audit" },
          ],
        },
        {
          label: "Evidence",
          items: [
            { label: "Red team results", link: "/redteam/" },
            { label: "Performance", slug: "docs/performance" },
            { label: "Known limitations", slug: "docs/limitations" },
          ],
        },
        {
          label: "Tools",
          items: [{ label: "Policy playground", link: "/playground/" }],
        },
        {
          label: "Reference",
          items: [{ label: "Architecture decisions", slug: "docs/decisions" }],
        },
      ],
    }),
  ],
  vite: {
    // The site reads policies, test cases and red team results from the repo.
    server: { fs: { allow: [".."] } },
  },
});

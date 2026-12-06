import starlight from "@astrojs/starlight";
import { defineConfig } from "astro/config";

export default defineConfig({
  site: "https://dynatrace-oss.github.io",
  base: "/kimera",
  integrations: [
    starlight({
      title: "Kimera",
      description:
        "Kubernetes attack techniques as MCP tools: an AI agent plans, runs and validates attack chains against clusters you are authorized to test.",
      logo: {
        src: "./src/assets/brand/kimera_logo.png",
        replacesTitle: true,
        alt: "Kimera",
      },
      favicon: "/favicon.png",
      social: [
        {
          icon: "github",
          label: "GitHub",
          href: "https://github.com/dynatrace-oss/kimera",
        },
      ],
      customCss: ["./src/styles/brand.css"],
      routeMiddleware: "./src/routeData.ts",
      components: {
        Footer: "./src/components/Footer.astro",
        ThemeSelect: "./src/components/ThemeSelect.astro",
        ThemeProvider: "./src/components/ThemeProvider.astro",
      },
      sidebar: [
        { label: "Overview", slug: "overview" },
        { label: "Authorized use", slug: "authorized-use" },
        {
          label: "Getting started",
          items: [
            { slug: "getting-started/install" },
            { slug: "getting-started/lab-cluster" },
            { slug: "getting-started/connect-an-agent" },
            { slug: "getting-started/first-assessment" },
            { slug: "getting-started/revert" },
          ],
        },
        {
          label: "Concepts",
          items: [
            { slug: "concepts/technique-model" },
            { slug: "concepts/safety-model" },
            { slug: "concepts/noise-budget" },
            { slug: "concepts/outcomes" },
            { slug: "concepts/defense-validation" },
            { slug: "concepts/remediation-scope" },
          ],
        },
        {
          label: "Guides",
          items: [
            { slug: "guides/admission-controls" },
            { slug: "guides/network-segmentation" },
            { slug: "guides/ci-helm-job" },
            { slug: "guides/dynatrace-enrichment" },
            { slug: "guides/write-a-technique" },
          ],
        },
        {
          label: "Reference",
          items: [
            { slug: "reference/mcp-tools" },
            { slug: "reference/cli" },
            { slug: "reference/techniques" },
            { slug: "reference/configuration" },
            { slug: "reference/helm" },
            { slug: "reference/architecture" },
          ],
        },
        { label: "Troubleshooting", slug: "troubleshooting" },
        { label: "Contribution guide", slug: "contribution-guide" },
      ],
    }),
  ],
});

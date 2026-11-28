import type { MetadataRoute } from "next";
import { absoluteUrl } from "../lib/site";

export default function robots(): MetadataRoute.Robots {
  return {
    rules: {
      userAgent: "*",
      allow: ["/", "/search", "/analytics", "/about", "/vulnerabilities/"],
      // Search result pages are canonical to /search and are not useful index targets.
      disallow: ["/search?"],
    },
    sitemap: absoluteUrl("/sitemap.xml"),
  };
}

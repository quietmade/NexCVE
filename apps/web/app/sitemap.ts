import type { MetadataRoute } from "next";

export default function sitemap(): MetadataRoute.Sitemap {
  return [
    { url: "http://localhost:3000", changeFrequency: "daily", priority: 1 },
    { url: "http://localhost:3000/search", changeFrequency: "daily", priority: .8 },
    { url: "http://localhost:3000/analytics", changeFrequency: "daily", priority: .7 },
    { url: "http://localhost:3000/about", changeFrequency: "monthly", priority: .5 },
  ];
}

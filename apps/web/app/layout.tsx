import type { Metadata, Viewport } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "NexCVE",
  description: "Source-backed vulnerability intelligence.",
  metadataBase: new URL("http://localhost:3000"),
  openGraph: { title: "NexCVE", description: "Source-backed vulnerability intelligence.", type: "website" },
};

export const viewport: Viewport = {
  themeColor: "#071116",
  colorScheme: "dark",
};

export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}

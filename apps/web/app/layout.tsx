import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "NexCVE",
  description: "Source-backed vulnerability intelligence.",
  metadataBase: new URL("http://localhost:3000"),
  openGraph: { title: "NexCVE", description: "Source-backed vulnerability intelligence.", type: "website" },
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

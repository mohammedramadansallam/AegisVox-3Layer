import "./globals.css";
import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "AegisVox-3L · Secure Voice Messaging",
  description: "Three-layer encrypted voice messaging (RSA-2048 → AES-256 → HMAC-SHA256) with MITM cryptanalysis",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}

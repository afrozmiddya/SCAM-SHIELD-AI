import type { Metadata } from "next";
import "./globals.css";
import { Navbar } from "@/components/layout/Navbar";
import { Footer } from "@/components/layout/Footer";

export const metadata: Metadata = {
  title: "SCAM SHIELD AI — Threat Intelligence & Scam Investigation Platform",
  description:
    "Detect, explain, and prevent digital scams across suspicious URLs, messages, and emails with deterministic security heuristics and Gemini AI reasoning.",
  icons: {
    icon: "/logo.png",
    apple: "/logo.png",
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="min-h-screen flex flex-col bg-[#05080d] text-slate-200 font-sans antialiased selection:bg-cyan-500/30 selection:text-cyan-100">
        <Navbar />
        <main className="flex-1 bg-cyber-grid">{children}</main>
        <Footer />
      </body>
    </html>
  );
}

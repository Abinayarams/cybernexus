import type { Metadata } from "next";
import { Inter } from "next/font/google";
import "./globals.css";
import { Toaster } from "sonner";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
  display: "swap",
});

export const metadata: Metadata = {
  title: {
    default: "CyberNexus XDR",
    template: "%s | CyberNexus XDR",
  },
  description: "Enterprise-grade Extended Detection and Response Platform",
  keywords: ["XDR", "cybersecurity", "threat detection", "incident response", "SIEM"],
  icons: {
    icon: "/favicon.ico",
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body className={`${inter.variable} font-sans antialiased bg-[#F8FAFC]`}>
        {children}
        <Toaster
          position="top-right"
          toastOptions={{
            style: {
              background: "white",
              border: "1px solid #E5E7EB",
              color: "#111827",
              boxShadow: "0 4px 6px -1px rgb(0 0 0 / 0.07)",
            },
          }}
        />
      </body>
    </html>
  );
}

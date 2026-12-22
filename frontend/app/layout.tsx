import type { Metadata, Viewport } from "next";
import "./base.css";

export const metadata: Metadata = {
  metadataBase: new URL("https://agentguard-lv3q.vercel.app"),
  title: "AgentGuard: pick an attack and watch it get stopped",
  description: "Replay published AI agent attacks such as EchoLeak against the real AgentGuard engine, then try your own.",
  openGraph: {
    title: "AgentGuard: pick an attack and watch it get stopped",
    description: "Replay published AI agent attacks against the real engine, then try your own.",
    type: "website",
  },
};

export const viewport: Viewport = { width: "device-width", initialScale: 1 };

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}

import type { Metadata } from "next";
import "@fontsource-variable/schibsted-grotesk";
import "./console.css";

export const metadata: Metadata = {
  title: "AgentGuard console",
  description: "Operator console for a running AgentGuard API.",
  robots: { index: false },
};

export default function ConsoleLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <div className="console">{children}</div>;
}

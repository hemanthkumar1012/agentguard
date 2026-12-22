import { NextResponse } from "next/server";

export const dynamic = "force-dynamic";

// The demo endpoints are public and work on synthetic data only, so no key is sent.
// AGENTGUARD_BACKEND_URL is not used here: an operator's API normally has the demo switched off.
const backend = () => process.env.AGENTGUARD_DEMO_URL || "https://agentguard-api-six.vercel.app";
const noStore = { "cache-control": "no-store" };

async function forward(path: string, init?: RequestInit) {
  try {
    const response = await fetch(new URL(`/demo/${path}`, backend()), {
      ...init, cache: "no-store", signal: AbortSignal.timeout(20_000),
    });
    return new NextResponse(await response.text(), {
      status: response.status,
      headers: { "content-type": "application/json", ...noStore },
    });
  } catch {
    return NextResponse.json({ detail: "The engine did not answer. Try again in a moment." }, { status: 502, headers: noStore });
  }
}

type Context = { params: Promise<{ action: string }> };

export async function GET(_request: Request, context: Context) {
  const { action } = await context.params;
  return action === "scenarios" ? forward("scenarios") : NextResponse.json({ detail: "Not found" }, { status: 404 });
}

export async function POST(request: Request, context: Context) {
  const { action } = await context.params;
  if (action !== "run" && action !== "try") return NextResponse.json({ detail: "Not found" }, { status: 404 });
  const body = await request.text();
  if (body.length > 8_000) return NextResponse.json({ detail: "That is too long for the demo." }, { status: 413 });
  return forward(action, { method: "POST", body, headers: { "content-type": "application/json" } });
}

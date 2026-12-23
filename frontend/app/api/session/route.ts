import { callApi, configured, fromAnotherSite, json, readSession, signIn, signOut, type Operator } from "../../../server/console";

export const dynamic = "force-dynamic";

const describe = ({ role, operator_id }: Operator) => ({ signed_in: true, configured: true, role, operator_id });

export async function GET(request: Request) {
  if (!configured()) return json({ signed_in: false, configured: false });
  const session = readSession(request);
  return json(session ? describe(session) : { signed_in: false, configured: true });
}

export async function POST(request: Request) {
  if (!configured()) return json({ detail: "The console is not configured" }, 503);
  if (fromAnotherSite(request)) return json({ detail: "Cross-site request refused" }, 403);
  const body = await request.json().catch(() => null);
  const key = typeof body?.key === "string" ? body.key.trim() : "";
  // printable ASCII only: anything else cannot be sent as a header
  if (!/^[\x21-\x7e]{1,512}$/.test(key)) return json({ detail: "Enter your operator key" }, 422);
  try {
    const response = await callApi("/operators/me", key);
    if (response.status === 401) return json({ detail: "The API does not know this key" }, 401);
    if (!response.ok) return json({ detail: `The API answered with an error (${response.status})` }, 502);
    const operator = await response.json() as Operator;
    return signIn(json(describe(operator)), key, { role: operator.role, operator_id: operator.operator_id });
  } catch {
    return json({ detail: "The AgentGuard API did not answer" }, 502);
  }
}

export async function DELETE(request: Request) {
  if (fromAnotherSite(request)) return json({ detail: "Cross-site request refused" }, 403);
  return signOut(json({ signed_in: false }));
}

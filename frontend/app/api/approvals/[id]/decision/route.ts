import { forward, fromAnotherSite, json, readSession } from "../../../../../server/console";

export const dynamic = "force-dynamic";

export async function POST(request: Request, context: { params: Promise<{ id: string }> }) {
  if (fromAnotherSite(request)) return json({ detail: "Cross-site request refused" }, 403);
  const { id } = await context.params;
  const body = await request.json().catch(() => null);
  if (!/^[A-Za-z0-9_-]{1,100}$/.test(id) || typeof body?.approved !== "boolean") return json({ detail: "Invalid decision" }, 422);
  // The API records the operator id that belongs to the key; this text is only what it falls back to without keys.
  const decided_by = readSession(request)?.operator_id ?? "console";
  return forward(request, `/approvals/${id}/decision`, { method: "POST", body: JSON.stringify({ approved: body.approved, decided_by }) });
}

import { forward, json } from "../../../../server/console";

export const dynamic = "force-dynamic";

const paths = new Map([
  ["snapshot", "/control-plane/snapshot"],
  ["agents", "/agents"],
  ["events", "/gateway/audit"],
  ["approvals", "/approvals"],
  ["credentials", "/security/credentials"],
]);

export async function GET(request: Request, context: { params: Promise<{ resource: string }> }) {
  const path = paths.get((await context.params).resource);
  return path ? forward(request, path) : json({ detail: "Not found" }, 404);
}

// Server-only code behind the console. Every request to the API carries the signed-in operator's own key,
// so the API applies that person's role and records that person's id. There is no shared key to fall back to.
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { NextResponse } from "next/server";

const COOKIE = "agentguard_session";
const LIFETIME_SECONDS = 8 * 60 * 60;

export type Operator = { role: string; operator_id: string | null };
type Session = Operator & { key: string; expires: number };

export function json(body: unknown, status = 200) {
  return NextResponse.json(body, { status, headers: { "cache-control": "no-store" } });
}

// AGENTGUARD_API_KEY is accepted here so that existing deployments keep working without a new setting.
// It only encrypts sessions; it is never sent to the API on anybody's behalf.
function cookieKey(): Buffer | null {
  const secret = process.env.AGENTGUARD_CONSOLE_SECRET || process.env.AGENTGUARD_API_KEY;
  return secret ? createHash("sha256").update(`agentguard-console-session:${secret}`).digest() : null;
}

export function configured() {
  return Boolean(process.env.AGENTGUARD_BACKEND_URL && cookieKey());
}

function seal(session: Session): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", cookieKey()!, iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(session), "utf8"), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), data]).toString("base64url");
}

function open(value: string): Session | null {
  try {
    const raw = Buffer.from(value, "base64url");
    const decipher = createDecipheriv("aes-256-gcm", cookieKey()!, raw.subarray(0, 12), { authTagLength: 16 });
    decipher.setAuthTag(raw.subarray(12, 28));
    const session = JSON.parse(Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString("utf8")) as Session;
    return session.expires > Date.now() ? session : null;
  } catch {
    return null;      // changed, expired, or made with another secret
  }
}

export function readSession(request: Request): Session | null {
  const cookie = (request.headers.get("cookie") ?? "").split(/;\s*/).find(part => part.startsWith(`${COOKIE}=`));
  return cookie && cookieKey() ? open(cookie.slice(COOKIE.length + 1)) : null;
}

export function signIn(response: NextResponse, key: string, operator: Operator) {
  response.cookies.set(COOKIE, seal({ ...operator, key, expires: Date.now() + LIFETIME_SECONDS * 1000 }), {
    httpOnly: true, sameSite: "strict", secure: process.env.NODE_ENV === "production", path: "/api", maxAge: LIFETIME_SECONDS,
  });
  return response;
}

export function signOut(response: NextResponse) {
  response.cookies.set(COOKIE, "", { httpOnly: true, sameSite: "strict", secure: process.env.NODE_ENV === "production", path: "/api", maxAge: 0 });
  return response;
}

// SameSite=Strict already keeps other sites from using the cookie; this also refuses a sign-in they start.
export function fromAnotherSite(request: Request) {
  const site = request.headers.get("sec-fetch-site");
  return site !== null && site !== "same-origin";
}

export async function callApi(path: string, key: string, init: RequestInit = {}) {
  return fetch(new URL(`/api/v1${path}`, process.env.AGENTGUARD_BACKEND_URL), {
    ...init, cache: "no-store", signal: AbortSignal.timeout(15_000),
    headers: { "content-type": "application/json", "x-api-key": key },
  });
}

/** Passes one request on with the signed-in operator's key. The API decides what that operator may do. */
export async function forward(request: Request, path: string, init: RequestInit = {}) {
  if (!configured()) return json({ detail: "The console is not configured" }, 503);
  const session = readSession(request);
  if (!session) return json({ detail: "Sign in first" }, 401);
  try {
    const upstream = await callApi(path, session.key, init);
    const response = new NextResponse(await upstream.text(), {
      status: upstream.status,
      headers: { "content-type": upstream.headers.get("content-type") ?? "application/json", "cache-control": "no-store" },
    });
    return upstream.status === 401 ? signOut(response) : response;      // the key was removed from the API
  } catch {
    return json({ detail: "The AgentGuard API did not answer" }, 502);
  }
}

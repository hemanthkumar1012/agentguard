// The built console against a small fake API: who may see and do what. Run `npm run build` first.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { after, before, beforeEach, test } from "node:test";

const nextBinary = createRequire(import.meta.url).resolve("next/dist/bin/next");
const KEYS = { "admin-key": "admin", "review-key": "reviewer", "view-key": "viewer" };
const SHARED = "shared-admin-key-that-must-never-be-used";
let keys, seen, api, web, base;

const listen = server => new Promise(done => server.listen(0, "127.0.0.1", () => done(server.address().port)));

async function startConsole(env) {
  const probe = createServer();
  const port = await listen(probe);
  await new Promise(done => probe.close(done));
  const child = spawn(process.execPath, [nextBinary, "start", "-p", String(port), "-H", "127.0.0.1"], { env: { PATH: process.env.PATH, NODE_ENV: "production", ...env }, stdio: "ignore" });
  const url = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 150; i++) {
    try { await fetch(`${url}/api/session`); return { child, url }; } catch { await new Promise(r => setTimeout(r, 100)); }
  }
  throw new Error("the console did not start");
}

before(async () => {
  // Like the real API: knows the keys, lets every role read, lets admins and reviewers decide.
  api = createServer((request, response) => {
    const key = request.headers["x-api-key"], role = keys[key];
    seen.push({ key, authorization: request.headers.authorization, method: request.method, url: request.url });
    const send = (status, body) => response.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
    if (!role) return send(401, { detail: "Unauthorized" });
    if (request.url === "/api/v1/operators/me") return send(200, { role, operator_id: `op_${role}`, authentication: true });
    if (request.method === "POST" && role === "viewer") return send(403, { detail: "Insufficient operator role" });
    send(200, { agents: [], role });
  });
  const apiPort = await listen(api);
  web = await startConsole({ AGENTGUARD_BACKEND_URL: `http://127.0.0.1:${apiPort}`, AGENTGUARD_API_KEY: SHARED });
  base = web.url;
});
after(() => { web?.child.kill(); api?.close(); });
beforeEach(() => { keys = { ...KEYS }; seen = []; });

const RESOURCES = ["snapshot", "agents", "events", "approvals", "credentials"];
const post = (path, body, headers = {}) => fetch(base + path, { method: "POST", body: JSON.stringify(body), headers: { "content-type": "application/json", ...headers } });
async function signIn(key) {
  const response = await post("/api/session", { key });
  return { response, header: response.headers.get("set-cookie") ?? "", cookie: (response.headers.get("set-cookie") ?? "").split(";")[0] };
}

test("without signing in, nothing is shown and the API is not even asked", async () => {
  for (const resource of RESOURCES) assert.equal((await fetch(`${base}/api/control-plane/${resource}`)).status, 401);
  assert.equal((await post("/api/approvals/apr_1/decision", { approved: true })).status, 401);
  assert.deepEqual(await (await fetch(`${base}/api/session`)).json(), { signed_in: false, configured: true });
  assert.deepEqual(seen, []);
});

test("a wrong key does not sign in", async () => {
  for (const [key, status] of [["nope", 401], ["", 422], ["two words", 422], [42, 422]]) {
    const { response, header } = await signIn(key);
    assert.equal(response.status, status);
    assert.equal(header, "");
  }
});

test("the browser never gets the key back, and scripts cannot read the session", async () => {
  const { response, header, cookie } = await signIn("admin-key");
  assert.deepEqual(await response.json(), { signed_in: true, configured: true, role: "admin", operator_id: "op_admin" });
  assert.match(header, /HttpOnly/i); assert.match(header, /Secure/i); assert.match(header, /SameSite=strict/i);
  for (const text of [cookie, Buffer.from(cookie.split("=")[1], "base64url").toString("latin1")]) assert.ok(!text.includes("admin-key"));
});

test("every request uses the operator's own key, never the shared one", async () => {
  for (const [key, role] of Object.entries(KEYS)) {
    const { cookie } = await signIn(key);
    seen = [];
    for (const resource of RESOURCES) assert.equal((await fetch(`${base}/api/control-plane/${resource}`, { headers: { cookie } })).status, 200);
    const decision = await post("/api/approvals/apr_1/decision", { approved: true }, { cookie });
    assert.equal(decision.status, role === "viewer" ? 403 : 200);
    assert.ok(seen.length === 6 && seen.every(r => r.key === key && r.authorization === undefined));
    assert.ok(!JSON.stringify(seen).includes(SHARED));
  }
});

test("a changed or foreign cookie is not a session", async () => {
  const { cookie } = await signIn("view-key");
  const changed = cookie.slice(0, -4) + (cookie.endsWith("AAAA") ? "BBBB" : "AAAA");
  seen = [];
  for (const value of [changed, "agentguard_session=", "agentguard_session=abc", "agentguard_session=" + Buffer.from('{"role":"admin","key":"admin-key","expires":9e15}').toString("base64url")])
    assert.equal((await fetch(`${base}/api/control-plane/agents`, { headers: { cookie: value } })).status, 401);
  assert.deepEqual(seen, []);
});

test("a key that is removed from the API ends the session", async () => {
  const { cookie } = await signIn("review-key");
  delete keys["review-key"];
  const response = await fetch(`${base}/api/control-plane/agents`, { headers: { cookie } });
  assert.equal(response.status, 401);
  assert.match(response.headers.get("set-cookie"), /agentguard_session=;/);
});

test("other sites cannot sign in, sign out or decide", async () => {
  const { cookie } = await signIn("admin-key");
  seen = [];
  const headers = { cookie, "sec-fetch-site": "cross-site" };
  assert.equal((await post("/api/session", { key: "admin-key" }, headers)).status, 403);
  assert.equal((await post("/api/approvals/apr_1/decision", { approved: true }, headers)).status, 403);
  assert.equal((await fetch(`${base}/api/session`, { method: "DELETE", headers })).status, 403);
  assert.deepEqual(seen, []);
});

test("only known resources and well-formed decisions are passed on", async () => {
  const { cookie } = await signIn("admin-key");
  seen = [];
  assert.equal((await fetch(`${base}/api/control-plane/vault`, { headers: { cookie } })).status, 404);
  assert.equal((await post("/api/approvals/..%2Fagents/decision", { approved: true }, { cookie })).status, 422);
  assert.equal((await post("/api/approvals/apr_1/decision", { approved: "yes" }, { cookie })).status, 422);
  assert.deepEqual(seen, []);
});

test("an unconfigured console, like the public demo's, says so and offers no sign-in", async () => {
  const bare = await startConsole({});
  try {
    assert.deepEqual(await (await fetch(`${bare.url}/api/session`)).json(), { signed_in: false, configured: false });
    assert.equal((await fetch(`${bare.url}/api/control-plane/agents`)).status, 503);
  } finally { bare.child.kill(); }
});

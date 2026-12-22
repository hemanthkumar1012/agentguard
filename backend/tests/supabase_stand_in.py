"""A stand-in for Supabase, so tests can run the real Supabase client without a project.

It does what PostgREST does with the requests this app makes: filters on columns, inserts, upserts, and a
filtered PATCH that changes only matching rows, one request at a time, and returns them. It knows nothing
about types, constraints or row-level security, so passing here is not proof against a real database.
"""
from collections import defaultdict
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from threading import Lock, Thread
from urllib.parse import parse_qsl, urlparse
from uuid import uuid4

from supabase import create_client

from app.supabase_store import SupabaseStore

FAKE_KEY = "eyJhbGciOiJub25lIn0.eyJyb2xlIjoidGVzdCJ9.dGVzdA"       # shaped like a JWT, signs nothing
NOT_FILTERS = {"select", "limit", "order", "columns", "on_conflict"}


class StandIn:
    def __init__(self):
        self.tables: dict[str, list[dict]] = defaultdict(list)
        self.requests: list[tuple[str, str]] = []
        self.lock = Lock()
        self.reads_meet = None          # a Barrier: every reader waits here before it gets its answer
        self.down = False
        stand_in = self

        class Handler(BaseHTTPRequestHandler):
            def handle_request(self):
                body = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)) or "null")
                url = urlparse(self.path)
                status, payload = (503, {"message": "stand-in is down"}) if stand_in.down else (
                    200, stand_in.answer(self.command, url.path.rsplit("/", 1)[1], dict(parse_qsl(url.query)), body))
                meet = stand_in.reads_meet
                if self.command == "GET" and meet:
                    meet.wait(5)
                if status == 200 and "vnd.pgrst.object" in (self.headers.get("accept") or ""):
                    payload = payload[0]
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PATCH = handle_request

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)

    def __enter__(self):
        Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_):
        self.server.shutdown()
        self.server.server_close()

    def answer(self, method: str, table: str, query: dict, body) -> list[dict]:
        with self.lock:
            self.requests.append((method, table))
            rows = self.tables[table]
            if method == "POST":
                added = []
                keys = [k for k in query.get("on_conflict", "").split(",") if k]
                for new in body if isinstance(body, list) else [body]:
                    same = next((r for r in rows if keys and all(r[k] == new[k] for k in keys)), None)
                    if same is None:
                        same = {"id": str(uuid4()), "created_at": datetime.now(timezone.utc).isoformat()}      # column defaults
                        rows.append(same)
                    same.update(new)
                    added.append(dict(same))
                return added
            found = [r for r in rows if all(self.matches(r, k, v) for k, v in query.items() if k not in NOT_FILTERS)]
            if method == "PATCH":
                for row in found:
                    row.update(body)
            if "order" in query:
                column, _, direction = query["order"].partition(".")
                found = sorted(found, key=lambda r: r[column], reverse=direction.startswith("desc"))
            return [dict(r) for r in found]

    @staticmethod
    def matches(row: dict, column: str, condition: str) -> bool:
        operator, _, value = condition.partition(".")
        assert operator in {"eq", "is"}, condition
        if operator == "is":
            return row.get(column) is None
        actual = row.get(column)
        return (str(actual).lower() if isinstance(actual, bool) else str(actual)) == value

    def store(self) -> SupabaseStore:
        """One worker's own connection."""
        return SupabaseStore(create_client(f"http://127.0.0.1:{self.server.server_port}", FAKE_KEY))

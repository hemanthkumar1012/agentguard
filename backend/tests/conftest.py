"""A Redis server that tests may kill, freeze, wipe and roll back. It never touches a shared one."""
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import time

import pytest


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class RedisServer:
    def __init__(self, directory: Path) -> None:
        self.dir, self.port, self.process = directory, free_port(), None
        self.url = f"redis://127.0.0.1:{self.port}/0"

    def client(self):
        import redis
        return redis.Redis.from_url(self.url, decode_responses=True, socket_timeout=2)

    def start(self) -> None:
        self.process = subprocess.Popen(
            ["redis-server", "--port", str(self.port), "--bind", "127.0.0.1", "--dir", str(self.dir), "--save", "",
             "--appendonly", "yes", "--appendfsync", "always"], stdout=subprocess.DEVNULL)
        for _ in range(100):
            try:
                if self.client().ping():
                    return
            except Exception:
                time.sleep(0.05)
        raise RuntimeError("redis-server did not start")

    def stop(self) -> None:
        if self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGCONT)
            self.process.kill()
            self.process.wait()

    def freeze(self) -> None:
        self.process.send_signal(signal.SIGSTOP)

    def thaw(self) -> None:
        self.process.send_signal(signal.SIGCONT)

    def restart(self, wipe: bool = False, restore: Path | None = None) -> None:
        self.stop()
        if wipe or restore:
            shutil.rmtree(self.dir / "appendonlydir")
        if restore:
            shutil.copytree(restore, self.dir / "appendonlydir")
        self.start()

    def backup(self, to: Path) -> Path:
        return Path(shutil.copytree(self.dir / "appendonlydir", to))


@pytest.fixture(scope="session")
def _redis_process(tmp_path_factory):
    if shutil.which("redis-server") is None:
        if os.getenv("AGENTGUARD_REQUIRE_REDIS_TESTS"):
            pytest.fail("redis-server is required here but not installed")
        pytest.skip("redis-server not installed")
    server = RedisServer(tmp_path_factory.mktemp("redis"))
    server.start()
    yield server
    server.stop()


@pytest.fixture
def redis_server(_redis_process):
    """Running and empty at the start of every test, whatever the previous one did to it."""
    server = _redis_process
    if server.process.poll() is not None:
        server.start()
    server.thaw()
    server.client().flushall()
    return server

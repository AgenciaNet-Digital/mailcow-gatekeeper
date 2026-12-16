"""Minimal Docker Engine API client over the unix socket (standard library only)."""

from __future__ import annotations

import http.client
import json
import socket
import struct
import time
from collections.abc import Iterator
from dataclasses import dataclass
from typing import BinaryIO
from urllib.parse import quote, urlencode


class DockerError(Exception):
    pass


class NotFound(DockerError):
    pass


class NotRunning(DockerError):
    """The container exists but is not running."""


@dataclass(frozen=True)
class Container:
    id: str
    name: str
    tty: bool


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float | None):
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._socket_path)
        except OSError:
            sock.close()
            raise
        self.sock = sock


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    chunks = []
    while size > 0:
        chunk = stream.read(size)
        if not chunk:
            break
        chunks.append(chunk)
        size -= len(chunk)
    return b"".join(chunks)


def demux(stream: BinaryIO) -> Iterator[tuple[int, bytes]]:
    """Split Docker's multiplexed stdout/stderr stream into (stream id, payload) frames."""
    while True:
        header = _read_exact(stream, 8)
        if len(header) < 8:
            return
        stream_id, size = struct.unpack(">BxxxI", header)
        payload = _read_exact(stream, size)
        if len(payload) < size:
            return
        yield stream_id, payload


class DockerClient:
    def __init__(self, socket_path: str = "/var/run/docker.sock", timeout: float = 30):
        self.socket_path = socket_path
        self.timeout = timeout

    def _open(self, method: str, path: str, body: object = None, timeout: float | None = None):
        conn = _UnixHTTPConnection(self.socket_path, timeout if timeout is not None else self.timeout)
        headers = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=data, headers=headers)
            return conn, conn.getresponse()
        except BaseException:
            conn.close()
            raise

    @staticmethod
    def _error(method: str, path: str, resp: http.client.HTTPResponse, data: bytes) -> DockerError:
        try:
            message = json.loads(data).get("message", "")
        except ValueError:
            message = data.decode(errors="replace").strip()
        cls = NotFound if resp.status == 404 else DockerError
        return cls(f"{method} {path.split('?')[0]}: HTTP {resp.status} {message}".strip())

    def _json(self, method: str, path: str, body: object = None, ok: tuple[int, ...] = (200,)):
        conn, resp = self._open(method, path, body)
        try:
            data = resp.read()
        finally:
            conn.close()
        if resp.status not in ok:
            raise self._error(method, path, resp, data)
        return json.loads(data) if data else None

    # --- containers -------------------------------------------------------

    def inspect(self, name_or_id: str) -> Container:
        info = self._json("GET", f"/containers/{quote(name_or_id, safe='')}/json")
        if not info["State"].get("Running"):
            raise NotRunning(f"container {info['Name'].lstrip('/')} is not running")
        return Container(info["Id"], info["Name"].lstrip("/"), bool(info["Config"].get("Tty")))

    def find_service(self, service: str, project: str | None = None) -> Container:
        """Find the running container of a docker compose service."""
        labels = [f"com.docker.compose.service={service}"]
        if project:
            labels.append(f"com.docker.compose.project={project}")
        filters = json.dumps({"label": labels, "status": ["running"]})
        found = self._json("GET", "/containers/json?" + urlencode({"filters": filters}))
        if not found:
            where = f" in compose project {project!r}" if project else ""
            raise NotFound(f"no running container for compose service {service!r}{where}")
        if len(found) > 1:
            names = ", ".join(c["Names"][0].lstrip("/") for c in found)
            raise DockerError(
                f"several containers for compose service {service!r} ({names}): set COMPOSE_PROJECT_NAME"
            )
        return self.inspect(found[0]["Id"])

    def resolve(self, name: str | None, service: str, project: str | None = None) -> Container:
        """Use the container called `name` if given (falling back to it as a service name),
        else the container of the compose service `service`."""
        if name:
            try:
                return self.inspect(name)
            except NotFound:
                return self.find_service(name, project)
        return self.find_service(service, project)

    # --- logs -------------------------------------------------------------

    def follow_logs(self, container: Container, since: str, read_timeout: float) -> Iterator[str]:
        """Yield log lines ("<RFC3339 timestamp> <message>") from `since` on, following new output.

        Raises TimeoutError when no line arrives within `read_timeout` seconds.
        """
        query = urlencode({"follow": 1, "stdout": 1, "stderr": 1, "timestamps": 1, "since": since})
        path = f"/containers/{container.id}/logs?{query}"
        conn, resp = self._open("GET", path, timeout=read_timeout)
        try:
            if resp.status != 200:
                raise self._error("GET", path, resp, resp.read())
            if container.tty:
                for raw in resp:
                    yield raw.decode("utf-8", errors="replace").rstrip("\r\n")
            else:
                for _, payload in demux(resp):
                    for raw in payload.splitlines():
                        yield raw.decode("utf-8", errors="replace")
        finally:
            conn.close()

    # --- exec -------------------------------------------------------------

    def exec(
        self, container: Container, cmd: list[str], env: list[str] | None = None, timeout: float = 60
    ) -> tuple[int, str, str]:
        """Run a command in a container. Returns (exit code, stdout, stderr)."""
        created = self._json(
            "POST",
            f"/containers/{container.id}/exec",
            {"Cmd": cmd, "Env": env or [], "AttachStdout": True, "AttachStderr": True},
            ok=(201,),
        )
        exec_id = created["Id"]
        path = f"/exec/{exec_id}/start"
        conn, resp = self._open("POST", path, {"Detach": False, "Tty": False}, timeout=timeout)
        out, err = [], []
        try:
            if resp.status != 200:
                raise self._error("POST", path, resp, resp.read())
            for stream_id, payload in demux(resp):
                (err if stream_id == 2 else out).append(payload)
        finally:
            conn.close()

        # The exit code can lag a moment behind the end of the output stream.
        deadline = time.monotonic() + 5
        while True:
            info = self._json("GET", f"/exec/{exec_id}/json")
            if not info.get("Running") or time.monotonic() > deadline:
                break
            time.sleep(0.1)
        code = info.get("ExitCode")
        return (
            -1 if code is None else code,
            b"".join(out).decode("utf-8", errors="replace"),
            b"".join(err).decode("utf-8", errors="replace"),
        )

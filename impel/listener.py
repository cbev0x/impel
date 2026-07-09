"""Connectback confirmer.

This is deliberately NOT a credential capturer. When impel fires a coercion
method it points the target at this listener; the *only* thing we need to prove
the vector is live is that the target machine connects back to us. So the
listener accepts the inbound TCP connection, notes the source and a coarse
protocol fingerprint (SMB vs HTTP) from the first few bytes, and closes.

It does not complete NTLM negotiation and never reads or emits the NTLM
response, so no net-NTLM material is produced. If you want the authenticating
account name or a crackable hash, point the trigger at your own Responder /
ntlmrelayx instead (validate --external) -- that's a deliberate separation.
"""
from __future__ import annotations

import socket
import threading
import time

from .models import CoercionEvent


def _fingerprint(first: bytes) -> str:
    """Classify the first bytes of a connectback. No auth parsing."""
    if not first:
        return "unknown"
    # SMB over TCP: 4-byte NetBIOS/session header then 0xFF 'SMB' or 0xFE 'SMB'.
    if len(first) >= 8 and first[4:8] in (b"\xffSMB", b"\xfeSMB"):
        return "smb"
    # Direct SMB2 without session header (rare) / other framings.
    if first[:4] in (b"\xffSMB", b"\xfeSMB"):
        return "smb"
    for verb in (b"GET ", b"HEAD ", b"OPTIONS ", b"PROPFIND", b"POST "):
        if first.startswith(verb):
            return "http"
    return "unknown"


class ConnectbackListener:
    """Bind a port and record inbound connectbacks. Context-manager friendly."""

    def __init__(self, bind_ip: str = "0.0.0.0", port: int = 445) -> None:
        self.bind_ip = bind_ip
        self.port = port
        self.events: list[CoercionEvent] = []
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()

    def start(self) -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((self.bind_ip, self.port))   # may raise PermissionError on :445
        s.listen(64)
        s.settimeout(0.5)
        self._sock = s
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self._handle(conn, addr)

    def _handle(self, conn: socket.socket, addr: tuple[str, int]) -> None:
        first = b""
        try:
            conn.settimeout(1.0)
            first = conn.recv(16)   # tiny peek for fingerprint only
        except Exception:
            pass
        finally:
            try:
                conn.close()   # we never negotiate; just drop it
            except Exception:
                pass
        ev = CoercionEvent(
            src_ip=addr[0],
            src_port=addr[1],
            proto=_fingerprint(first),
            ts=time.time(),
        )
        with self._lock:
            self.events.append(ev)

    def events_from(self, ip: str, since: float) -> list[CoercionEvent]:
        with self._lock:
            return [e for e in self.events if e.src_ip == ip and e.ts >= since]

    def wait_for(self, ip: str, since: float, timeout: float) -> list[CoercionEvent]:
        """Block up to `timeout`s for a connectback from `ip`."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            hits = self.events_from(ip, since)
            if hits:
                return hits
            time.sleep(0.25)
        return self.events_from(ip, since)

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass

    def __enter__(self) -> "ConnectbackListener":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

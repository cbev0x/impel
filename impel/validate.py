"""validate orchestration.

Stand up one connectback listener, then for each (target, vector) fire the
coercion trigger and wait for the target to reach back. The listener confirms
coercion; the RPC return code does not.
"""
from __future__ import annotations

import socket
import time

from . import triggers
from .enum import Credentials
from .listener import ConnectbackListener
from .models import ValidateResult
from .vectors import by_key


def _resolve(target: str) -> str | None:
    try:
        return socket.gethostbyname(target)
    except Exception:
        return None


class ValidateConfig:
    def __init__(
        self,
        listener: str,           # IP the target connects back to (routable)
        bind_ip: str = "0.0.0.0",
        bind_port: int = 445,
        http: bool = False,
        http_port: int = 80,
        marker: str = "impel",
        wait: float = 8.0,
        external: bool = False,  # user runs their own listener; we only fire
    ) -> None:
        self.listener = listener
        self.bind_ip = bind_ip
        self.bind_port = bind_port
        self.http = http
        self.http_port = http_port
        self.marker = marker
        self.wait = wait
        self.external = external


def validate(
    targets: list[str],
    vector_keys: list[str],
    creds: Credentials,
    cfg: ValidateConfig,
) -> tuple[list[ValidateResult], str]:
    """Returns (results, warning). warning is '' unless the listener couldn't bind."""
    results: list[ValidateResult] = []

    listener: ConnectbackListener | None = None
    warning = ""
    if not cfg.external:
        listener = ConnectbackListener(cfg.bind_ip, cfg.bind_port)
        try:
            listener.start()
        except PermissionError:
            warning = (
                f"cannot bind :{cfg.bind_port} (needs root/CAP_NET_BIND_SERVICE). "
                "Use --external with your own listener, or --http on a high port."
            )
            listener = None
        except OSError as e:
            warning = f"cannot bind :{cfg.bind_port} ({e})"
            listener = None

    try:
        for target in targets:
            tip = _resolve(target) or target
            for key in vector_keys:
                v = by_key(key)
                res = ValidateResult(
                    target=target,
                    vector=key,
                    method=(v.methods[0] if v and v.methods else "?"),
                    listener=cfg.listener,
                )
                since = time.time()
                outcome = triggers.fire(
                    key, target, cfg.listener, creds,
                    http=cfg.http, http_port=cfg.http_port, marker=cfg.marker,
                )
                res.fired = outcome.fired
                res.method = outcome.method
                res.fire_detail = outcome.detail

                if listener is not None and outcome.fired:
                    hits = listener.wait_for(tip, since, cfg.wait)
                    res.events = hits
                    res.coerced = bool(hits)
                results.append(res)
    finally:
        if listener is not None:
            listener.stop()

    return results, warning

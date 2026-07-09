"""Target expansion: single host, CIDR range, or a file of either."""
from __future__ import annotations

import ipaddress
import os


def _expand_one(token: str) -> list[str]:
    token = token.strip()
    if not token or token.startswith("#"):
        return []
    # CIDR -> host addresses (skip network/broadcast for real ranges).
    if "/" in token:
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            return [token]  # not a network; treat as a literal (e.g. hostname)
        if net.num_addresses <= 2:
            return [str(h) for h in net]
        return [str(h) for h in net.hosts()]
    return [token]


def expand_targets(items: list[str]) -> list[str]:
    """Expand a mix of hosts, CIDRs, and @file references into unique targets."""
    out: list[str] = []
    seen: set[str] = set()

    def _add(host: str) -> None:
        if host and host not in seen:
            seen.add(host)
            out.append(host)

    for item in items:
        item = item.strip()
        if item.startswith("@"):
            path = item[1:]
            if not os.path.isfile(path):
                raise FileNotFoundError(f"target file not found: {path}")
            with open(path, "r", encoding="utf-8") as fh:
                for line in fh:
                    for h in _expand_one(line):
                        _add(h)
        else:
            for h in _expand_one(item):
                _add(h)
    return out

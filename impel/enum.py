"""Coercion-surface enumeration engine.

For each host, for each vector, for each candidate pipe: open the named pipe over
SMB and attempt to bind the interface UUID/version. The bind outcome tells us
whether the coercion surface is present, present-but-access-denied, or absent.

No coercion method is ever *invoked* here -- this module only fingerprints the
attack surface. Actually firing a method (at a listener you control) is the
separate `validate` module.
"""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

from impacket.dcerpc.v5 import transport
from impacket.dcerpc.v5.rpcrt import DCERPCException
from impacket.uuid import uuidtup_to_bin

from .models import HostResult, PipeResult, ProbeStatus, ScanResult, VectorResult
from .vectors import VECTORS, Vector


class Credentials:
    """Auth material passed through to impacket transports."""

    def __init__(
        self,
        username: str = "",
        password: str = "",
        domain: str = "",
        lmhash: str = "",
        nthash: str = "",
        aes_key: str = "",
        kerberos: bool = False,
        kdc_host: str | None = None,
        timeout: int = 5,
    ) -> None:
        self.username = username
        self.password = password
        self.domain = domain
        self.lmhash = lmhash
        self.nthash = nthash
        self.aes_key = aes_key
        self.kerberos = kerberos
        self.kdc_host = kdc_host
        self.timeout = timeout


def _classify_error(exc: Exception) -> tuple[ProbeStatus, str]:
    msg = str(exc)
    low = msg.lower()
    if "access_denied" in low or "access denied" in low or "0xc0000022" in low:
        return ProbeStatus.ACCESS_DENIED, "STATUS_ACCESS_DENIED"
    if "object_name_not_found" in low or "0xc0000034" in low or "bad_network_name" in low:
        return ProbeStatus.NOT_FOUND, "pipe not found"
    # impacket returns "abstract_syntax_not_supported" (underscores) alongside
    # "provider_rejection" in the bind-NAK string; match both forms.
    if ("abstract syntax" in low or "abstract_syntax" in low
            or "bind_nak" in low or "syntaxes not supported" in low
            or "provider_rejection" in low):
        return ProbeStatus.BIND_REJECTED, "interface not served on pipe"
    if "logon_failure" in low or "0xc000006d" in low or "authentication" in low:
        return ProbeStatus.ACCESS_DENIED, "authentication failed"
    if isinstance(exc, (socket.timeout, socket.error, ConnectionError)):
        return ProbeStatus.UNREACHABLE, msg
    return ProbeStatus.ERROR, msg


def _probe_pipe(target: str, pipe: str, vector: Vector, creds: Credentials) -> PipeResult:
    """Bind one interface on one pipe. Returns the outcome."""
    binding = rf"ncacn_np:{target}[\pipe\{pipe}]"
    try:
        rpctransport = transport.DCERPCTransportFactory(binding)
        rpctransport.set_connect_timeout(creds.timeout)
        if hasattr(rpctransport, "set_credentials"):
            rpctransport.set_credentials(
                creds.username,
                creds.password,
                creds.domain,
                creds.lmhash,
                creds.nthash,
                creds.aes_key,
            )
        if creds.kerberos and hasattr(rpctransport, "set_kerberos"):
            rpctransport.set_kerberos(True, creds.kdc_host)

        dce = rpctransport.get_dce_rpc()
        dce.connect()
        try:
            dce.bind(uuidtup_to_bin(vector.uuid))
            status, detail = ProbeStatus.PRESENT, "bound"
        finally:
            try:
                dce.disconnect()
            except Exception:
                pass
        return PipeResult(pipe=pipe, status=status, detail=detail)
    except DCERPCException as exc:
        status, detail = _classify_error(exc)
        return PipeResult(pipe=pipe, status=status, detail=detail)
    except Exception as exc:  # noqa: BLE001 - normalise all transport failures
        status, detail = _classify_error(exc)
        return PipeResult(pipe=pipe, status=status, detail=detail)


def _smb_reachable(target: str, creds: Credentials) -> tuple[bool, str]:
    """Cheap TCP/445 liveness check before we hammer every pipe."""
    try:
        with socket.create_connection((target, 445), timeout=creds.timeout):
            return True, ""
    except Exception as exc:  # noqa: BLE001
        return False, f"445 unreachable: {exc}"

# Pipes that are NOT DCERPC -- probe via SMB open only, no bind attempt.
_NON_DCERPC_PIPES = frozenset({"MsFteWds"})


def _probe_raw_pipe(target: str, pipe: str, creds: Credentials) -> PipeResult:
    """Check pipe presence via SMB open without attempting a DCERPC bind.
    Used for raw-binary-protocol pipes like WSP's MsFteWds that are not DCERPC.
    """
    from impacket.smbconnection import SMBConnection
    from impacket.smbconnection import SessionError as SMBSessionError
    try:
        smb = SMBConnection(target, target, sess_port=445, timeout=creds.timeout)
        if creds.kerberos:
            smb.kerberosLogin(creds.username, creds.password, creds.domain,
                              creds.lmhash, creds.nthash, creds.aes_key, creds.kdc_host)
        else:
            smb.login(creds.username, creds.password, creds.domain,
                      creds.lmhash, creds.nthash)
        tid = smb.connectTree("IPC$")
        try:
            fid = smb.createFile(tid, pipe)
            smb.closeFile(tid, fid)
            smb.disconnectTree(tid)
            smb.logoff()
            return PipeResult(pipe=pipe, status=ProbeStatus.PRESENT,
                              detail="pipe open (non-DCERPC)")
        except SMBSessionError as exc:
            smb.logoff()
            err = str(exc)
            if "ACCESS_DENIED" in err or "0xc0000022" in err:
                return PipeResult(pipe=pipe, status=ProbeStatus.ACCESS_DENIED,
                                  detail="STATUS_ACCESS_DENIED")
            if "OBJECT_NAME_NOT_FOUND" in err or "BAD_NETPATH" in err or "0xc0000034" in err:
                return PipeResult(pipe=pipe, status=ProbeStatus.NOT_FOUND,
                                  detail="pipe not found")
            return PipeResult(pipe=pipe, status=ProbeStatus.NOT_FOUND, detail=err[:80])
    except Exception as exc:  # noqa: BLE001
        return PipeResult(pipe=pipe, status=ProbeStatus.UNREACHABLE, detail=str(exc)[:80])




def scan_host(
    target: str,
    creds: Credentials,
    selected: list[Vector] | None = None,
) -> HostResult:
    vectors = selected if selected is not None else list(VECTORS)
    host = HostResult(target=target)

    live, why = _smb_reachable(target, creds)
    if not live:
        host.reachable = False
        host.error = why
        return host
    host.reachable = True

    for vector in vectors:
        vr = VectorResult(
            key=vector.key,
            family=vector.family,
            protocol=vector.protocol,
            reachable=False,
            methods=list(vector.methods),
        )
        for pipe in vector.pipes:
            if pipe in _NON_DCERPC_PIPES:
                pr = _probe_raw_pipe(target, pipe, creds)
            else:
                pr = _probe_pipe(target, pipe, vector, creds)
            vr.pipes.append(pr)
            if pr.status.is_positive():
                vr.reachable = True
                # Once a vector is confirmed reachable we could stop early, but
                # enumerating *every* answering pipe is exactly the EFSR insight
                # worth keeping, so we probe them all.
        host.vectors.append(vr)

    return host


def scan(
    targets: list[str],
    creds: Credentials,
    selected: list[Vector] | None = None,
    workers: int = 10,
) -> ScanResult:
    result = ScanResult(
        meta={
            "target_count": len(targets),
            "vector_count": len(selected if selected is not None else VECTORS),
            "auth": "kerberos" if creds.kerberos
            else ("hash" if creds.nthash else "password"),
        }
    )

    if workers <= 1 or len(targets) == 1:
        for t in targets:
            result.hosts.append(scan_host(t, creds, selected))
        return result

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(scan_host, t, creds, selected): t for t in targets}
        by_target: dict[str, HostResult] = {}
        for fut in as_completed(futures):
            hr = fut.result()
            by_target[hr.target] = hr
    # preserve input order
    for t in targets:
        if t in by_target:
            result.hosts.append(by_target[t])
    return result

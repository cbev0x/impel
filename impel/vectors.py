"""Coercion vector knowledge base.

Each entry describes one RPC interface known to be abusable for authentication
coercion: the interface UUID/version, every named pipe it has been observed to
answer on, the coercion methods it exposes (for reporting / the future validate
module), and defender metadata (mitigation + the Windows telemetry it throws).

Sources are the public MS-* protocol specs and the established coercion research
corpus (PrinterBug/PetitPotam/DFSCoerce/ShadowCoerce and the eventlog/WSP work).
UUIDs are given as (uuid_string, version_string) for impacket.uuid.uuidtup_to_bin.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Vector:
    key: str                      # short id, e.g. "MS-EFSR"
    family: str                   # popular name, e.g. "PetitPotam"
    protocol: str                 # full protocol name
    uuid: tuple[str, str]         # (uuid, version) for uuidtup_to_bin
    pipes: tuple[str, ...]        # candidate named pipes (probed in order)
    methods: tuple[str, ...]      # coercion-capable opnums (by name)
    mitigation: str               # one-line defender guidance
    event_ids: tuple[str, ...] = ()   # telemetry the trigger tends to raise
    notes: str = ""

    # netsh rpc filter blocks by interface UUID; expose it for defend mode.
    @property
    def filter_uuid(self) -> str:
        return self.uuid[0].lower()


# The canonical set. Ordered roughly by how commonly each is exposed by default.
VECTORS: tuple[Vector, ...] = (
    Vector(
        key="MS-RPRN",
        family="PrinterBug",
        protocol="Print System Remote Protocol",
        uuid=("12345678-1234-ABCD-EF00-0123456789AB", "1.0"),
        pipes=("spoolss",),
        methods=(
            "RpcRemoteFindFirstPrinterChangeNotificationEx",
            "RpcRemoteFindFirstPrinterChangeNotification",
        ),
        mitigation="Disable the Print Spooler on servers that do not print; "
        "block MS-RPRN via RPC filter where the spooler must run.",
        event_ids=("Security 4624/4625 (machine acct)", "Sysmon 3 (net conn)"),
        notes="Spooler is enabled by default on many roles; classic vector. Windows Server 2025 does NOT expose \\pipe\\spoolss over SMB by default -- the pipe is withheld at the OS level regardless of Spooler state or credential privilege. Enable via Group Policy: Computer Configuration > Administrative Templates > Printers > Allow Print Spooler to accept client connections. MS-PAR shares this restriction.",
    ),
    Vector(
        key="MS-PAR",
        family="PrinterBug (async)",
        protocol="Print System Asynchronous Remote Protocol",
        uuid=("76F03F96-CDFD-44FC-A22C-64950A001209", "1.0"),
        pipes=("spoolss",),
        methods=("RpcAsyncOpenPrinter",),
        mitigation="Same as MS-RPRN: disable spooler or apply RPC filter.",
        event_ids=("Security 4624/4625 (machine acct)",),
        notes="Async spooler interface. Coercion is a single RpcAsyncOpenPrinter "
        "(opnum 0) whose pPrinterName is a UNC pointing at the listener; survives "
        "some RPRN-only mitigations since it is a distinct interface.",
    ),
    Vector(
        key="MS-EFSR",
        family="PetitPotam",
        protocol="Encrypting File System Remote Protocol",
        uuid=("c681d488-d850-11d0-8c52-00c04fd90f7e", "1.0"),
        # EFSR floats across several pipes; probing all of them is the point.
        pipes=("lsarpc", "efsrpc", "samr", "netlogon", "lsass"),
        methods=(
            "EfsRpcOpenFileRaw",
            "EfsRpcEncryptFileSrv",
            "EfsRpcDecryptFileSrv",
            "EfsRpcQueryUsersOnFile",
            "EfsRpcQueryRecoveryAgents",
            "EfsRpcAddUsersToFile",
            "EfsRpcFileKeyInfo",
        ),
        mitigation="Apply the EFSR patches; enforce SMB signing + EPA on relay "
        "targets; restrict inbound to lsarpc/efsrpc where feasible.",
        event_ids=("Security 4624/4625 (machine acct)", "Sysmon 3"),
        notes="Multi-pipe reachability is the defining trait; OpenFileRaw is "
        "the most reliable trigger post-patch depending on rollup.",
    ),
    Vector(
        # Second EFSR interface UUID some builds register separately.
        key="MS-EFSR-alt",
        family="PetitPotam",
        protocol="Encrypting File System Remote Protocol (alt interface)",
        uuid=("df1941c5-fe89-4e79-bf10-463657acf44d", "1.0"),
        pipes=("efsrpc", "lsarpc"),
        methods=("EfsRpcOpenFileRaw",),
        mitigation="See MS-EFSR.",
        notes="Alternate EFS interface UUID; presence varies by build.",
    ),
    Vector(
        key="MS-DFSNM",
        family="DFSCoerce",
        protocol="Distributed File System (DFS) Namespace Management",
        uuid=("4fc742e0-4a10-11cf-8273-00aa004ae673", "3.0"),
        pipes=("netdfs",),
        methods=("NetrDfsRemoveStdRoot", "NetrDfsAddStdRoot"),
        mitigation="Restrict who can manage DFS; block MS-DFSNM via RPC filter "
        "on DCs where DFS management is not needed remotely.",
        event_ids=("Security 4624/4625 (machine acct)",),
        notes="Requires the DFS interface; typically present on DCs.",
    ),
    Vector(
        key="MS-FSRVP",
        family="ShadowCoerce",
        protocol="File Server Remote VSS Protocol",
        uuid=("a8e0653c-2744-4389-a61d-7373df8b2292", "1.0"),
        pipes=("FssagentRpc",),
        methods=("GetSupportedVersion", "SetContext", "IsPathShadowCopied", "IsPathSupported"),
        mitigation="Patch FSRVP; the File Server VSS Agent Service is not "
        "installed by default — remove it where unused.",
        event_ids=("Security 4624/4625 (machine acct)",),
        notes="Handshake (GetSupportedVersion → SetContext) required on patched "
        "hosts before IsPath* calls. Coercion fires on IsPathShadowCopied (opnum 9) "
        "or IsPathSupported (opnum 8).",
    ),
    Vector(
        key="MS-EVEN",
        family="EventLog coercion",
        protocol="EventLog Remoting Protocol",
        uuid=("82273fdc-e32a-18c3-3f78-827929dc23ea", "0.0"),
        pipes=("eventlog",),
        methods=("ElfrOpenBELW",),
        mitigation="Apply current rollups; block MS-EVEN via RPC filter where "
        "remote backup-eventlog is not needed.",
        event_ids=("Security 4624/4625 (machine acct)",),
        notes="Backup-eventlog open path; a later addition to the corpus.",
    ),
    Vector(
        key="MS-EVEN6",
        family="EventLog coercion (v6)",
        protocol="EventLog Remoting Protocol Version 6.0",
        uuid=("f6beaff7-1e19-4fbb-9f8f-b89e2018337c", "1.0"),
        pipes=("eventlog",),
        methods=("EvtRpcOpenLogHandle",),
        mitigation="See MS-EVEN.",
        notes="Confirmed bindable on Windows Server 2025 (all patch levels tested in reflect.lab: DC01, SRV01, SRV02). EvtRpcOpenLogHandle (opnum 17) takes a Channel parameter -- passing a UNC path triggers outbound auth. Treat as a reliable companion to MS-EVEN on Server 2025 targets.",
    ),
    Vector(
        key="MS-WSP",
        family="WSPCoerce",
        protocol="Windows Search Protocol",
        uuid=("bad611b0-158a-4a44-b0ad-42fbdbab0d5d", "1.0"),
        pipes=("MsFteWds",),
        methods=("CPMConnectIn", "CPMCreateQueryIn"),
        mitigation="Disable Windows Search (wsearch) where not required. The "
        "MsFteWds pipe is only present when the service runs; it is disabled "
        "by default on Windows Server >=2016.",
        event_ids=("Security 4624/4625 (machine acct)",),
        notes="Raw binary protocol over named pipe (not DCERPC). Coercion "
        "embeds the listener UNC as a SCOPE in CPMCreateQueryIn; the indexer "
        "authenticates outbound when resolving it. Off by default on Server "
        ">=2016 -- most effective against workstations.",
    ),
)


def by_key(key: str) -> Vector | None:
    for v in VECTORS:
        if v.key.lower() == key.lower():
            return v
    return None


def families() -> list[str]:
    seen: list[str] = []
    for v in VECTORS:
        if v.family not in seen:
            seen.append(v.family)
    return seen

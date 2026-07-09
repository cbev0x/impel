"""defend — per-vector remediation, netsh rpc filter generator, Sigma rules.

Takes the output of an enum scan (HostResult list or a JSON blob from
``impel enum --json``) and produces three artifacts for each host that has
confirmed coercion surface:

1. Rich mitigation report (stderr) — what to do, per vector, with operational
   context (e.g. RPRN+PAR share spoolss, killing one kills both).

2. netsh rpc filter script (--netsh DIR) — a ready-to-deploy .txt file per
   host, run with ``netsh -f <file>.txt``.  One block rule per interface UUID.
   MS-WSP is excluded (it is not DCERPC; there is no UUID-based RPC filter for
   it — service disablement is the correct mitigation).

3. Sigma YAML rules (--sigma DIR) — one .yml per vector *family*, written only
   for families that were seen across the scanned fleet.  Each rule targets the
   most precise detection primitive available (Sysmon 18 named-pipe, Sysmon 3
   outbound connect, and Security 4624 machine-account logon).
"""
from __future__ import annotations

import datetime
import json
import os
import uuid as _uuid_mod
from dataclasses import dataclass, field
from typing import Any

from .models import HostResult, ScanResult, VectorResult
from .vectors import VECTORS, Vector, by_key


# ---------------------------------------------------------------------------
# Per-vector remediation metadata (supplements vectors.py)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class VectorRemediation:
    key: str
    # One-line action (goes in the report summary table)
    action: str
    # PowerShell snippet(s) for scripted remediation
    powershell: tuple[str, ...]
    # Whether this interface has a meaningful RPC filter (WSP does not)
    rpc_filterable: bool = True
    # Which named pipe to target for Sysmon 18 detection
    sysmon_pipe: str = ""
    # Which process makes the outbound coercion connection (for Sysmon 3)
    coerce_process: str = ""
    # Additional cross-vector operational notes
    ops_note: str = ""


_REMEDIATION: dict[str, VectorRemediation] = {v.key: v for v in (
    VectorRemediation(
        key="MS-RPRN",
        action="Disable Print Spooler on non-print servers (also blocks MS-PAR)",
        powershell=(
            "Stop-Service Spooler -Force",
            "Set-Service Spooler -StartupType Disabled",
        ),
        sysmon_pipe="spoolss",
        coerce_process="spoolsv.exe",
        ops_note="MS-RPRN and MS-PAR share the \\pipe\\spoolss pipe and the same "
                 "service. Disabling the Print Spooler mitigates both; if the spooler "
                 "must run, block both UUIDs via RPC filter.",
    ),
    VectorRemediation(
        key="MS-PAR",
        action="Disable Print Spooler (same service/pipe as MS-RPRN)",
        powershell=(
            "Stop-Service Spooler -Force",
            "Set-Service Spooler -StartupType Disabled",
        ),
        sysmon_pipe="spoolss",
        coerce_process="spoolsv.exe",
        ops_note="See MS-RPRN. If the spooler must run, block the PAR UUID "
                 "(76F03F96-...) via RPC filter in addition to the RPRN UUID.",
    ),
    VectorRemediation(
        key="MS-EFSR",
        action="Apply Microsoft patches; block UUIDs via RPC filter (both EFSR UUIDs)",
        powershell=(
            "# RPC filter is the surgical fix -- see generated .netsh script",
            "# For relay hardening on targets:",
            'Set-SmbServerConfiguration -RequireSecuritySignature $true -Force',
            'Set-ItemProperty -Path "HKLM:\\System\\CurrentControlSet\\Services\\NTDS\\Parameters" '
            '-Name "LdapEnforceChannelBinding" -Value 2',
        ),
        sysmon_pipe="efsrpc",
        coerce_process="lsass.exe",
        ops_note="EFSR floats across lsarpc, efsrpc, samr, netlogon, lsass. The "
                 "RPC filter blocks by UUID regardless of pipe, so it remains effective "
                 "even as the pipe changes. Both UUIDs (c681d488 and df1941c5) must be "
                 "blocked; they are separate interface registrations.",
    ),
    VectorRemediation(
        key="MS-EFSR-alt",
        action="Block alternate EFSR UUID (df1941c5) via RPC filter alongside primary",
        powershell=(
            "# Covered by the MS-EFSR netsh script -- both UUIDs are included",
        ),
        sysmon_pipe="efsrpc",
        coerce_process="lsass.exe",
        ops_note="Alternate EFS interface UUID. Always block alongside the primary "
                 "MS-EFSR UUID; presence varies by build.",
    ),
    VectorRemediation(
        key="MS-DFSNM",
        action="Block MS-DFSNM via RPC filter; restrict DFS management access",
        powershell=(
            "# RPC filter is the recommended fix -- see generated .netsh script",
            "# Audit who has DFS management rights:",
            "Get-DfsNamespaceAccess -Path \\\\<domain>\\<namespace>",
        ),
        sysmon_pipe="netdfs",
        coerce_process="dfssvc.exe",
        ops_note="DFSCoerce requires the DFS Namespace service. If DFS is not in use, "
                 "stopping the DFS service is a stronger mitigation than the RPC filter. "
                 "If DFS management is needed, the RPC filter scopes the block to the "
                 "interface without breaking DFS replication.",
    ),
    VectorRemediation(
        key="MS-FSRVP",
        action="Remove File Server VSS Agent role or block via RPC filter",
        powershell=(
            "Uninstall-WindowsFeature FS-VSS-Agent",
            "# If the role is needed, use the RPC filter (see .netsh script)",
        ),
        sysmon_pipe="FssagentRpc",
        coerce_process="vssvc.exe",
        ops_note="The File Server VSS Agent Service is not installed by default. "
                 "If present only for legacy backup compatibility, removing the role "
                 "is cleaner than filtering. The GetSupportedVersion/SetContext "
                 "handshake requirement on patched hosts does not eliminate the coercion "
                 "risk if any domain account can reach the pipe.",
    ),
    VectorRemediation(
        key="MS-EVEN",
        action="Block remote backup-eventlog access via RPC filter",
        powershell=(
            "# RPC filter is the recommended fix -- see generated .netsh script",
            "# Verify nothing legitimate uses remote backup eventlog:",
            "Get-WinEvent -ComputerName <target> -ListLog * | Where-Object {$_.LogMode -eq 'AutoBackup'}",
        ),
        sysmon_pipe="eventlog",
        coerce_process="svchost.exe",
        ops_note="Remote backup-eventlog (ElfrOpenBELW) is rarely required in modern "
                 "environments. The RPC filter blocks the interface without affecting "
                 "normal remote event log viewing (which uses a different opnum path).",
    ),
    VectorRemediation(
        key="MS-EVEN6",
        action="Block EVEN6 interface via RPC filter if present",
        powershell=(
            "# RPC filter is the recommended fix -- see generated .netsh script",
        ),
        sysmon_pipe="eventlog",
        coerce_process="svchost.exe",
        ops_note="Modern EventLog Remoting Protocol v6 interface. Block alongside "
                 "MS-EVEN for complete eventlog coercion coverage.",
    ),
    VectorRemediation(
        key="MS-WSP",
        action="Disable Windows Search service (wsearch) where indexing is not required",
        powershell=(
            "Stop-Service WSearch -Force",
            "Set-Service WSearch -StartupType Disabled",
        ),
        rpc_filterable=False,   # WSP is not DCERPC; no UUID-based RPC filter
        sysmon_pipe="MsFteWds",
        coerce_process="SearchIndexer.exe",
        ops_note="MS-WSP uses a raw binary protocol over \\pipe\\MsFteWds, not DCERPC. "
                 "There is no UUID-based RPC filter applicable to it. Service "
                 "disablement is the correct mitigation. Disabled by default on "
                 "Windows Server >=2016; primarily a workstation vector.",
    ),
)}


# ---------------------------------------------------------------------------
# netsh rpc filter script generator
# ---------------------------------------------------------------------------

def _netsh_block(uuid: str, comment: str) -> str:
    # netsh has no comment syntax; comment param kept for internal use only
    return (
        f"add rule layer=um actiontype=block\n"
        f"add condition field=if_uuid matchtype=equal data={uuid}\n"
        f"add filter\n"
    )


def generate_netsh_script(host: str, vectors: list[VectorResult]) -> str | None:
    """Return a netsh rpc filter script string for the confirmed vectors on host.
    Returns None if no filterable vectors are present.
    """
    lines: list[str] = []
    seen: set[str] = set()

    for vr in vectors:
        v = by_key(vr.key)
        if not v:
            continue
        rem = _REMEDIATION.get(vr.key)
        if rem and not rem.rpc_filterable:
            continue  # WSP: no UUID filter applicable
        uuid = v.filter_uuid
        if uuid in seen:
            continue
        seen.add(uuid)
        lines.append(_netsh_block(uuid, f"{vr.key} ({vr.family})"))

    if not lines:
        return None

    # Metadata goes in filename only -- netsh has no comment syntax.
    # Any rem/:: line inside a netsh -f script causes a harmless error but
    # breaks the visual output, so we emit clean filter commands only.
    header = "rpc filter\n"
    return header + "\n".join(lines) + "\nquit\n"


# ---------------------------------------------------------------------------
# Sigma rule generator
# ---------------------------------------------------------------------------

_SIGMA_HEADER = """\
title: RPC Authentication Coercion via {family} ({key})
id: {rule_id}
status: experimental
description: >
    Detects potential {family} authentication coercion via {key}
    ({protocol}). A domain account remotely invoked a coercion-capable
    RPC method; the target machine account may authenticate outbound
    to an attacker-controlled listener.
references:
    - https://github.com/cbev0x/impel
author: impel / cbev0x
date: {date}
tags:
    - attack.lateral_movement
    - attack.credential_access
    - attack.t1187
    - attack.t1557
"""

_SIGMA_SYSMON_PIPE = """\
logsource:
    product: windows
    category: pipe_connected
detection:
    selection:
        EventID: 18
        PipeName|endswith: '{pipe}'
    filter_local:
        SourceProcessGUID: '{{00000000-0000-0000-0000-000000000000}}'
    condition: selection and not filter_local
falsepositives:
    - Legitimate remote administration accessing the {pipe} pipe
level: medium
"""

_SIGMA_SYSMON_NETCONN = """\
logsource:
    product: windows
    category: network_connection
detection:
    selection:
        EventID: 3
        Image|endswith: '{process}'
        Initiated: 'true'
    filter_local:
        DestinationIp|startswith:
            - '127.'
            - '::1'
    condition: selection and not filter_local
falsepositives:
    - Legitimate remote print/indexing/VSS operations
level: medium
"""

_SIGMA_SECURITY_4624 = """\
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4624
        LogonType: 3
        TargetUserName|endswith: '$'
        AuthenticationPackageName: NTLM
    condition: selection
falsepositives:
    - Legitimate machine account network logons (Kerberos preferred; NTLM
      machine-account type-3 logons from unexpected sources warrant review)
level: low
"""


def generate_sigma_rules(v: Vector) -> dict[str, str]:
    """Return {filename: yaml_content} for each Sigma rule for this vector."""
    rem = _REMEDIATION.get(v.key)
    rules: dict[str, str] = {}
    date = datetime.date.today().isoformat().replace("-", "/")

    def _header(suffix: str) -> str:
        return _SIGMA_HEADER.format(
            family=v.family,
            key=v.key,
            protocol=v.protocol,
            rule_id=str(_uuid_mod.uuid4()),
            date=date,
        ) + f"# detection type: {suffix}\n"

    if rem and rem.sysmon_pipe:
        fname = f"sigma_{v.key.lower().replace('-', '_')}_pipe.yml"
        rules[fname] = _header("Sysmon named-pipe") + _SIGMA_SYSMON_PIPE.format(
            pipe=rem.sysmon_pipe,
        )

    if rem and rem.coerce_process:
        fname = f"sigma_{v.key.lower().replace('-', '_')}_netconn.yml"
        rules[fname] = _header("Sysmon outbound network") + _SIGMA_SYSMON_NETCONN.format(
            process=rem.coerce_process,
        )

    # Security 4624 rule is shared across families but keyed per vector for
    # writeup granularity.
    fname = f"sigma_{v.key.lower().replace('-', '_')}_4624.yml"
    rules[fname] = _header("Security 4624 machine-account logon") + _SIGMA_SECURITY_4624

    return rules


# ---------------------------------------------------------------------------
# Rich report rendering (lives in console.py but generated here)
# ---------------------------------------------------------------------------

def build_defend_report(
    hosts: list[HostResult],
) -> list[dict[str, Any]]:
    """Return structured per-host remediation data (input to both rich and JSON)."""
    report = []
    for host in hosts:
        if not host.reachable:
            continue
        positive = host.positive_vectors()
        if not positive:
            continue
        host_entry: dict[str, Any] = {
            "host": host.target,
            "vectors": [],
            "netsh_script": generate_netsh_script(host.target, positive),
        }
        for vr in positive:
            v = by_key(vr.key)
            rem = _REMEDIATION.get(vr.key)
            host_entry["vectors"].append({
                "key": vr.key,
                "family": vr.family,
                "pipes": vr.positive_pipes(),
                "action": rem.action if rem else v.mitigation if v else "",
                "powershell": list(rem.powershell) if rem else [],
                "ops_note": rem.ops_note if rem else "",
                "rpc_filterable": rem.rpc_filterable if rem else True,
                "mitigation": v.mitigation if v else "",
                "event_ids": list(v.event_ids) if v else [],
            })
        report.append(host_entry)
    return report


# ---------------------------------------------------------------------------
# File output helpers
# ---------------------------------------------------------------------------

def write_netsh_scripts(report: list[dict], out_dir: str) -> list[str]:
    """Write one .txt netsh script per host. Returns list of written paths."""
    os.makedirs(out_dir, exist_ok=True)
    written = []
    for entry in report:
        script = entry.get("netsh_script")
        if not script:
            continue
        fname = entry["host"].replace(".", "_").replace("\\", "_") + "_rpc_filter.txt"
        path = os.path.join(out_dir, fname)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(script)
        written.append(path)
    return written


def write_sigma_rules(report: list[dict], out_dir: str) -> list[str]:
    """Write Sigma YAML files for every vector family seen. Returns written paths."""
    os.makedirs(out_dir, exist_ok=True)
    written = []
    seen_keys: set[str] = set()
    for entry in report:
        for ventry in entry["vectors"]:
            key = ventry["key"]
            if key in seen_keys:
                continue
            seen_keys.add(key)
            v = by_key(key)
            if not v:
                continue
            for fname, content in generate_sigma_rules(v).items():
                path = os.path.join(out_dir, fname)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(content)
                written.append(path)
    return written

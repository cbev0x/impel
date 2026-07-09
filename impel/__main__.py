"""impel CLI.

Human output -> stderr (rich). Machine output (--json) -> stdout.
Subcommand layout mirrors CS2: `enum` is live; validate/research/defend land next.
"""
from __future__ import annotations

import argparse
import json
import sys

from . import console
from .enum import Credentials, scan
from .vectors import VECTORS, by_key, families


def _parse_hashes(h: str) -> tuple[str, str]:
    if not h:
        return "", ""
    if ":" in h:
        lm, nt = h.split(":", 1)
        return lm, nt
    return "", h


def _build_creds(args) -> Credentials:
    lmhash, nthash = _parse_hashes(args.hashes or "")
    return Credentials(
        username=args.username or "",
        password=args.password or "",
        domain=args.domain or "",
        lmhash=lmhash,
        nthash=nthash,
        aes_key=args.aes_key or "",
        kerberos=args.kerberos,
        kdc_host=args.dc_ip or None,
        timeout=args.timeout,
    )


def _select_vectors(args):
    if not args.vector:
        return None
    selected = []
    for k in args.vector:
        v = by_key(k)
        if v is None:
            console.warn(f"unknown vector '{k}' (skipped)")
            continue
        selected.append(v)
    return selected or None


def cmd_enum(args) -> int:
    from .targets import expand_targets

    creds = _build_creds(args)
    selected = _select_vectors(args)

    try:
        targets = expand_targets(args.targets)
    except FileNotFoundError as exc:
        console.err(str(exc))
        return 2
    if not targets:
        console.err("no targets after expansion")
        return 2

    result = scan(targets, creds, selected, workers=args.workers)

    if not args.json:
        console.banner(result.meta)
        for host in result.hosts:
            console.render_host(host)
        console.render_summary(result)
    else:
        json.dump(result.to_dict(), sys.stdout, indent=2)
        sys.stdout.write("\n")

    any_surface = any(h.positive_vectors() for h in result.hosts if h.reachable)
    return 0 if any_surface else 1


def cmd_research_dump(args) -> int:
    from .research import dump_epm
    from .targets import expand_targets
    targets = expand_targets(args.targets)
    all_eps: list[dict] = []
    for target in targets:
        eps, err = dump_epm(target, timeout=args.timeout)
        if not args.json:
            console.render_epm_dump(target, eps, err)
        all_eps.append({"target": target, "error": err,
                        "endpoints": [e.to_dict() for e in eps]})
    if args.json:
        json.dump(all_eps, sys.stdout, indent=2); sys.stdout.write("\n")
    return 0 if any(h["endpoints"] for h in all_eps) else 1


def cmd_research_flag(args) -> int:
    from .research import dump_epm, flag_candidates
    from .targets import expand_targets
    targets = expand_targets(args.targets)
    output: list[dict] = []
    for target in targets:
        eps, err = dump_epm(target, timeout=args.timeout)
        if err and not args.json:
            console.err(f"{target}: {err}")
            continue
        cands = flag_candidates(eps)
        if not args.json:
            if not cands:
                console.info(f"{target}: no flagged candidates")
            else:
                console.render_candidates(target, cands)
        output.append({"target": target, "candidates": [c.to_dict() for c in cands]})
    if args.json:
        json.dump(output, sys.stdout, indent=2); sys.stdout.write("\n")
    return 0 if any(h["candidates"] for h in output) else 1


def cmd_research_probe(args) -> int:
    from .research import probe_interface
    creds = _build_creds(args)
    try:
        lo, hi = (int(x) for x in args.opnums.split("-", 1))
    except Exception:
        console.err("--opnums must be in the form START-END (e.g. 0-20)")
        return 2
    if not args.listener:
        console.err("--listener IP is required for probe")
        return 2
    if not args.json:
        console.banner({"target_count": 1, "vector_count": hi - lo + 1, "auth":
                        "kerberos" if creds.kerberos else ("hash" if creds.nthash else "password")})
        console.info(f"probe {args.uuid} [{args.pipe}] opnums {lo}-{hi} on {args.target}")
        console.info(f"listener={args.listener}  external={args.external}")
    results, err = probe_interface(
        target=args.target, uuid_str=args.uuid,
        version=args.version, pipe=args.pipe,
        opnum_range=(lo, hi), creds=creds,
        listener_ip=args.listener, wait=args.wait,
        external=args.external,
    )
    if err:
        console.err(err); return 2
    if args.json:
        json.dump({"target": args.target, "uuid": args.uuid,
                   "pipe": args.pipe, "results": results},
                  sys.stdout, indent=2); sys.stdout.write("\n")
    else:
        console.render_probe_results(args.target, args.uuid, args.pipe, results)
    coerced = any(r.get("coerced") for r in results)
    return 0 if coerced else 1


def cmd_defend(args) -> int:
    from .defend import build_defend_report, write_netsh_scripts, write_sigma_rules
    from .enum import scan, Credentials
    from .targets import expand_targets
    import sys

    if not args.from_json and not args.targets:
        console.err("provide target(s) or --from-json FILE")
        return 2

    # Input: either --from-json FILE/- or run enum directly
    if args.from_json:
        src = args.from_json
        try:
            raw = sys.stdin.read() if src == "-" else open(src).read()
            data = json.loads(raw)
        except Exception as exc:
            console.err(f"could not read scan JSON: {exc}")
            return 2

        # Reconstruct HostResult objects from JSON
        from .models import HostResult, VectorResult, PipeResult, ProbeStatus
        hosts = []
        for hd in data.get("hosts", []):
            hr = HostResult(
                target=hd["target"],
                reachable=hd.get("reachable", False),
                error=hd.get("error", ""),
            )
            for vd in hd.get("vectors", []):
                vr = VectorResult(
                    key=vd["key"],
                    family=vd["family"],
                    protocol=vd.get("protocol", ""),
                    reachable=vd.get("reachable", False),
                    methods=vd.get("methods", []),
                )
                for pd in vd.get("pipes", []):
                    vr.pipes.append(PipeResult(
                        pipe=pd["pipe"],
                        status=ProbeStatus(pd["status"]),
                        detail=pd.get("detail", ""),
                    ))
                hr.vectors.append(vr)
            hosts.append(hr)
    else:
        creds = _build_creds(args)
        try:
            targets = expand_targets(args.targets)
        except FileNotFoundError as exc:
            console.err(str(exc))
            return 2
        if not targets:
            console.err("no targets after expansion")
            return 2
        if not args.json:
            console.banner({
                "target_count": len(targets),
                "vector_count": 9,
                "auth": "kerberos" if creds.kerberos else ("hash" if creds.nthash else "password"),
            })
            console.info("running enum before defend …")
        result = scan(targets, creds, workers=args.workers)
        hosts = result.hosts

    report = build_defend_report(hosts)

    netsh_paths: list[str] = []
    sigma_paths: list[str] = []

    if args.netsh:
        netsh_paths = write_netsh_scripts(report, args.netsh)
    if args.sigma:
        sigma_paths = write_sigma_rules(report, args.sigma)

    if args.json:
        json.dump({"report": report}, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        if not report:
            console.info("no confirmed coercion surface found — nothing to mitigate")
        else:
            for entry in report:
                console.render_defend_host(entry)
            console.render_defend_summary(report, netsh_paths, sigma_paths)

    return 0 if report else 1


def cmd_validate(args) -> int:
    from .targets import expand_targets
    from .validate import ValidateConfig, validate
    from . import triggers

    creds = _build_creds(args)

    try:
        targets = expand_targets(args.targets)
    except FileNotFoundError as exc:
        console.err(str(exc))
        return 2
    if not targets:
        console.err("no targets after expansion")
        return 2

    # Which vectors to fire: user selection intersected with implemented triggers.
    impl = set(triggers.supported())
    if args.vector:
        keys = [k.upper() for k in args.vector]
        unsup = [k for k in keys if k not in impl]
        for k in unsup:
            console.warn(f"no trigger for '{k}' yet (implemented: {', '.join(sorted(impl))})")
        keys = [k for k in keys if k in impl]
    else:
        keys = sorted(impl)
    if not keys:
        console.err("no fireable vectors selected")
        return 2

    cfg = ValidateConfig(
        listener=args.listener,
        bind_ip=args.bind,
        bind_port=args.bind_port,
        http=args.http,
        http_port=args.http_port,
        marker=args.marker,
        wait=args.wait,
        external=args.external,
    )

    if not args.json:
        console.banner({"target_count": len(targets), "vector_count": len(keys),
                        "auth": creds.kerberos and "kerberos" or (creds.nthash and "hash" or "password")})
        console.info(f"listener={args.listener} bind={args.bind}:{args.bind_port} "
                     f"{'http' if args.http else 'smb'} external={args.external}")

    results, warning = validate(targets, keys, creds, cfg)

    if args.json:
        payload = {"warning": warning, "results": [r.to_dict() for r in results]}
        json.dump(payload, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        console.render_validate(results, warning)

    return 0 if any(r.coerced for r in results) else 1


def cmd_vectors(args) -> int:
    """List the coercion vector knowledge base."""
    if args.json:
        payload = [
            {
                "key": v.key,
                "family": v.family,
                "protocol": v.protocol,
                "uuid": v.uuid[0],
                "version": v.uuid[1],
                "pipes": list(v.pipes),
                "methods": list(v.methods),
                "mitigation": v.mitigation,
            }
            for v in VECTORS
        ]
        json.dump(payload, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0

    from rich.table import Table
    from rich import box

    t = Table(box=box.SIMPLE_HEAVY, title="impel coercion vector database")
    t.add_column("Vector", style="bold")
    t.add_column("Family", style="cyan")
    t.add_column("Pipes", style="magenta")
    t.add_column("Methods", justify="right")
    for v in VECTORS:
        t.add_row(v.key, v.family, ", ".join(v.pipes), str(len(v.methods)))
    console.con.print(t)
    console.info(f"{len(VECTORS)} vectors across {len(families())} families")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="impel",
        description="Coerced-Origin Auth eXplorer - RPC coercion surface scanner",
    )
    sub = p.add_subparsers(dest="command", required=True)

    # shared auth options
    def add_auth(sp):
        a = sp.add_argument_group("authentication")
        a.add_argument("-u", "--username", help="username")
        a.add_argument("-p", "--password", help="password")
        a.add_argument("-d", "--domain", help="domain (FQDN)")
        a.add_argument("-H", "--hashes", help="[LM:]NT hash")
        a.add_argument("--aes-key", help="AES key for Kerberos")
        a.add_argument("-k", "--kerberos", action="store_true", help="use Kerberos")
        a.add_argument("--dc-ip", help="KDC / DC IP for Kerberos")

    # enum
    e = sub.add_parser("enum", help="enumerate coercion surface on target(s)")
    e.add_argument("targets", nargs="+", help="host, CIDR, or @file")
    e.add_argument("--vector", action="append", help="limit to vector key (repeatable)")
    e.add_argument("--workers", type=int, default=10, help="concurrent hosts")
    e.add_argument("--timeout", type=int, default=5, help="per-connection timeout (s)")
    e.add_argument("--json", action="store_true", help="JSON to stdout")
    add_auth(e)
    e.set_defaults(func=cmd_enum)

    # research
    res = sub.add_parser("research",
        help="EPM dump, candidate flagging, novel-primitive probe harness")
    res_sub = res.add_subparsers(dest="research_cmd", required=True)

    # research dump
    rd = res_sub.add_parser("dump", help="full EPM interface dump")
    rd.add_argument("targets", nargs="+", help="host(s) to dump")
    rd.add_argument("--timeout", type=int, default=5)
    rd.add_argument("--json", action="store_true")
    rd.set_defaults(func=cmd_research_dump)

    # research flag
    rf = res_sub.add_parser("flag",
        help="dump + heuristic triage for coercion candidates")
    rf.add_argument("targets", nargs="+", help="host(s) to analyse")
    rf.add_argument("--timeout", type=int, default=5)
    rf.add_argument("--json", action="store_true")
    rf.set_defaults(func=cmd_research_flag)

    # research probe
    rp = res_sub.add_parser("probe",
        help="fire a UNC parameter across an opnum range and detect coercion")
    rp.add_argument("target", help="host to probe")
    rp.add_argument("--uuid", required=True, help="interface UUID to probe")
    rp.add_argument("--pipe", required=True, help="named pipe to bind on")
    rp.add_argument("--version", default="1.0", help="interface version (default 1.0)")
    rp.add_argument("--opnums", default="0-20",
                    help="opnum range to probe START-END (default 0-20)")
    rp.add_argument("-L", "--listener", required=True,
                    help="your IP for the coercion connectback")
    rp.add_argument("--wait", type=float, default=6.0,
                    help="seconds to wait for connectback per opnum")
    rp.add_argument("--external", action="store_true",
                    help="don't start listener; fire only (use your own Responder)")
    rp.add_argument("--timeout", type=int, default=5)
    rp.add_argument("--json", action="store_true")
    add_auth(rp)
    rp.set_defaults(func=cmd_research_probe)

    # defend
    df = sub.add_parser(
        "defend",
        help="generate per-vector mitigations, netsh rpc filters, and Sigma rules",
    )
    df.add_argument("targets", nargs="*",
                    help="host, CIDR, or @file (runs enum first; omit with --from-json)")
    df.add_argument("--from-json", metavar="FILE",
                    help="read enum --json output instead of scanning (use - for stdin)")
    df.add_argument("--netsh", metavar="DIR",
                    help="write netsh rpc filter scripts to DIR")
    df.add_argument("--sigma", metavar="DIR",
                    help="write Sigma YAML rules to DIR")
    df.add_argument("--workers", type=int, default=10,
                    help="concurrent hosts (when running enum internally)")
    df.add_argument("--timeout", type=int, default=5,
                    help="per-connection timeout (s)")
    df.add_argument("--json", action="store_true", help="JSON to stdout")
    add_auth(df)
    df.set_defaults(func=cmd_defend)

    # validate
    val = sub.add_parser(
        "validate",
        help="fire a coercion trigger at a listener you control and confirm it",
    )
    val.add_argument("targets", nargs="+", help="host, CIDR, or @file")
    val.add_argument("-L", "--listener", required=True,
                     help="IP the target should connect back to (your box)")
    val.add_argument("--vector", action="append",
                     help="limit to vector key (repeatable); default = all implemented")
    val.add_argument("--bind", default="0.0.0.0", help="local bind address")
    val.add_argument("--bind-port", type=int, default=445,
                     help="local listener port (445 needs root)")
    val.add_argument("--http", action="store_true",
                     help="HTTP/WebDAV coercion form (\\\\host@port\\...)")
    val.add_argument("--http-port", type=int, default=80, help="port for --http UNC")
    val.add_argument("--marker", default="impel", help="share name in the UNC")
    val.add_argument("--wait", type=float, default=8.0,
                     help="seconds to wait for connectback per fire")
    val.add_argument("--external", action="store_true",
                     help="do not start a listener; just fire (use your own Responder)")
    val.add_argument("--timeout", type=int, default=5, help="per-connection timeout (s)")
    val.add_argument("--json", action="store_true", help="JSON to stdout")
    add_auth(val)
    val.set_defaults(func=cmd_validate)

    # vectors (knowledge base listing)
    v = sub.add_parser("vectors", help="list the coercion vector database")
    v.add_argument("--json", action="store_true", help="JSON to stdout")
    v.set_defaults(func=cmd_vectors)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        console.err("interrupted")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())

"""CS2-flavoured terminal presentation layer.

All human-facing output goes to stderr so that --json on stdout stays a clean,
pipeable stream (matching the DeleGator/CS2 stdout|stderr split).
"""
from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich import box

from .models import HostResult, ProbeStatus, ScanResult

# stderr console for all decoration; stdout is reserved for machine output.
con = Console(stderr=True, highlight=False)

BANNER = r"""
 _                      _
(_)_ __ ___  _ __   ___| |    i m p e l
| | '_ ` _ \| '_ \ / _ \ |    rpc coercion surface mapper
| | | | | | | |_) |  __/ |
|_|_| |_| |_| .__/ \___|_|
            |_|
"""

_STATUS_STYLE = {
    ProbeStatus.PRESENT: ("bold green", "REACHABLE"),
    ProbeStatus.ACCESS_DENIED: ("yellow", "DENIED"),
    ProbeStatus.BIND_REJECTED: ("dim", "no-iface"),
    ProbeStatus.NOT_FOUND: ("dim", "absent"),
    ProbeStatus.UNREACHABLE: ("red", "unreachable"),
    ProbeStatus.ERROR: ("red", "error"),
}


def banner(meta: dict) -> None:
    con.print(Text(BANNER, style="bold cyan"))
    sub = f"targets={meta.get('target_count', '?')}  "
    sub += f"vectors={meta.get('vector_count', '?')}  "
    sub += f"auth={meta.get('auth', '?')}"
    con.print(f"[dim]{sub}[/dim]\n")


def status_cell(status: ProbeStatus) -> Text:
    style, label = _STATUS_STYLE[status]
    return Text(label, style=style)


def render_host(host: HostResult) -> None:
    if not host.reachable:
        con.print(
            Panel(
                Text(host.error or "SMB unreachable", style="red"),
                title=f"[bold]{host.target}[/bold]",
                border_style="red",
                box=box.ROUNDED,
            )
        )
        return

    table = Table(box=box.SIMPLE_HEAVY, expand=False, pad_edge=False)
    table.add_column("Vector", style="bold")
    table.add_column("Family", style="cyan")
    table.add_column("Status")
    table.add_column("Pipes", style="magenta")
    table.add_column("Methods", style="dim")

    positives = 0
    for v in host.vectors:
        st = v.best_status
        if v.reachable:
            positives += 1
        pipes = ", ".join(v.positive_pipes()) or "-"
        methods = str(len(v.methods))
        table.add_row(v.key, v.family, status_cell(st), pipes, methods)

    border = "green" if positives else "grey37"
    title = f"[bold]{host.target}[/bold]  "
    title += f"[green]{positives} reachable[/green]" if positives else "[dim]no vectors[/dim]"
    con.print(Panel(table, title=title, border_style=border, box=box.ROUNDED))


def render_summary(result: ScanResult) -> None:
    total_hosts = len(result.hosts)
    live = [h for h in result.hosts if h.reachable]
    hot = [h for h in live if h.positive_vectors()]

    # Which families showed up across the fleet.
    fam_counts: dict[str, int] = {}
    for h in hot:
        for v in h.positive_vectors():
            fam_counts[v.family] = fam_counts.get(v.family, 0) + 1

    t = Table(box=box.MINIMAL, title="[bold]summary[/bold]", title_justify="left")
    t.add_column("metric", style="dim")
    t.add_column("value", style="bold")
    t.add_row("targets", str(total_hosts))
    t.add_row("smb reachable", str(len(live)))
    t.add_row("with coercion surface", f"[green]{len(hot)}[/green]")
    con.print(t)

    if fam_counts:
        ft = Table(box=box.MINIMAL, title="[bold]families seen[/bold]", title_justify="left")
        ft.add_column("family", style="cyan")
        ft.add_column("hosts", style="bold", justify="right")
        for fam, n in sorted(fam_counts.items(), key=lambda x: -x[1]):
            ft.add_row(fam, str(n))
        con.print(ft)


def render_validate(results, warning: str = "") -> None:
    if warning:
        warn(warning)

    t = Table(box=box.SIMPLE_HEAVY, title="[bold]validate[/bold]", title_justify="left")
    t.add_column("Target", style="bold")
    t.add_column("Vector", style="cyan")
    t.add_column("Method", style="dim")
    t.add_column("Fired")
    t.add_column("Coerced")
    t.add_column("Connectback", style="magenta")

    coerced_n = 0
    for r in results:
        fired = Text("yes", style="green") if r.fired else Text("no", style="red")
        if r.coerced:
            coerced_n += 1
            coerced = Text("COERCED", style="bold green")
            cb = ", ".join(
                f"{e.src_ip}:{e.src_port}/{e.proto}" for e in r.events
            )
        else:
            coerced = Text("-", style="dim") if r.fired else Text("n/a", style="dim")
            cb = "" if r.fired else r.fire_detail[:40]
        t.add_row(r.target, r.vector, r.method, fired, coerced, cb or "-")

    con.print(t)
    style = "bold green" if coerced_n else "dim"
    con.print(f"[{style}]{coerced_n}/{len(results)} coerced[/{style}]")


def render_epm_dump(target: str, endpoints: list, error: str = "") -> None:
    if error:
        con.print(Panel(Text(error, style="red"), title=f"[bold]{target}[/bold]",
                        border_style="red", box=box.ROUNDED))
        return
    t = Table(box=box.SIMPLE_HEAVY, title=f"[bold]{target}[/bold] — {len(endpoints)} interfaces")
    t.add_column("UUID", style="dim", width=36)
    t.add_column("Ver", width=5)
    t.add_column("Protocol", style="cyan", width=12)
    t.add_column("Endpoint", style="magenta", width=20)
    t.add_column("Annotation / Known")
    for ep in endpoints:
        if ep.is_coercion_vector:
            style = "bold red"
            label = f"[bold red]⚑ COERCION[/bold red] {ep.known_as}"
        elif ep.is_known_ms:
            style = "dim"
            label = f"[dim]{ep.known_as}[/dim]"
        else:
            style = "yellow"
            label = ep.annotation or "[yellow]unknown[/yellow]"
        t.add_row(ep.uuid, ep.version, ep.protocol, ep.endpoint, label, style=style)
    con.print(t)


def render_candidates(target: str, candidates: list) -> None:
    coercion = [c for c in candidates if c.endpoint.is_coercion_vector]
    novel    = [c for c in candidates if not c.endpoint.is_coercion_vector]

    if coercion:
        con.print(f"[bold red]  {len(coercion)} known coercion vector(s) registered on {target}[/bold red]")
        for c in coercion:
            con.print(f"    [red]⚑[/red] [bold]{c.endpoint.uuid}[/bold]  {c.endpoint.known_as}  [{c.endpoint.protocol}] {c.endpoint.endpoint}")

    if novel:
        t = Table(box=box.SIMPLE_HEAVY,
                  title=f"[bold yellow]{len(novel)} novel candidates — {target}[/bold yellow]",
                  title_justify="left")
        t.add_column("Priority", justify="right", style="bold")
        t.add_column("UUID", style="dim", width=36)
        t.add_column("Protocol", style="cyan")
        t.add_column("Endpoint", style="magenta")
        t.add_column("Reasons")
        for c in novel:
            t.add_row(
                str(c.priority),
                c.endpoint.uuid,
                c.endpoint.protocol,
                c.endpoint.endpoint,
                "; ".join(c.reasons),
            )
        con.print(t)


def render_probe_results(target: str, uuid: str, pipe: str, results: list) -> None:
    coerced = [r for r in results if r.get("coerced")]
    fired   = [r for r in results if r.get("fired")]
    t = Table(box=box.SIMPLE_HEAVY,
              title=f"probe {uuid} [{pipe}] on {target}  "
                    f"[green]{len(coerced)} coerced[/green] / {len(fired)} fired / {len(results)} probed")
    t.add_column("Opnum", justify="right", style="bold")
    t.add_column("Fired")
    t.add_column("Coerced")
    t.add_column("Detail", style="dim")
    for r in results:
        fired_cell  = Text("yes", "green")  if r["fired"]   else Text("no",  "dim")
        coerce_cell = Text("COERCED", "bold green") if r["coerced"] else Text("-", "dim")
        t.add_row(str(r["opnum"]), fired_cell, coerce_cell, r.get("detail", "")[:60])
    con.print(t)
    if coerced:
        con.print(f"[bold green]  coercion confirmed on opnum(s): {[r['opnum'] for r in coerced]}[/bold green]")


def render_defend_host(entry: dict) -> None:
    """Render one host's defend report as a rich panel."""
    from rich.table import Table
    host = entry["host"]
    vectors = entry["vectors"]
    has_filter = bool(entry.get("netsh_script"))

    # Summary table: one row per vector
    t = Table(box=box.SIMPLE_HEAVY, expand=False, pad_edge=False)
    t.add_column("Vector", style="bold")
    t.add_column("Family", style="cyan")
    t.add_column("Action", style="yellow", max_width=52)
    t.add_column("RPC Filter", justify="center")

    for v in vectors:
        filterable = Text("yes", style="green") if v["rpc_filterable"] else Text("svc", style="dim")
        t.add_row(v["key"], v["family"], v["action"], filterable)

    title = f"[bold]{host}[/bold]  [green]{len(vectors)} vector(s)[/green]"
    if has_filter:
        title += "  [dim]netsh script ready[/dim]"
    con.print(Panel(t, title=title, border_style="yellow", box=box.ROUNDED))

    # Per-vector detail blocks
    for v in vectors:
        con.print(f"  [bold cyan]{v['key']}[/bold cyan]  [dim]{v['family']}[/dim]")
        if v["ops_note"]:
            con.print(f"  [dim]{v['ops_note']}[/dim]")
        if v["powershell"]:
            con.print("  [bold]PowerShell remediation:[/bold]")
            for cmd in v["powershell"]:
                con.print(f"    [green]{cmd}[/green]")
        if v["event_ids"]:
            con.print(f"  [bold]Detection telemetry:[/bold] {', '.join(v['event_ids'])}")
        con.print()


def render_defend_summary(report: list, netsh_paths: list, sigma_paths: list) -> None:
    t = Table(box=box.MINIMAL, title="[bold]defend summary[/bold]", title_justify="left")
    t.add_column("metric", style="dim")
    t.add_column("value", style="bold")
    t.add_row("hosts with surface", str(len(report)))
    t.add_row("netsh scripts written", str(len(netsh_paths)))
    t.add_row("sigma rules written", str(len(sigma_paths)))
    con.print(t)
    for p in netsh_paths:
        con.print(f"  [green]netsh[/green]  {p}")
    for p in sigma_paths:
        con.print(f"  [cyan]sigma[/cyan]  {p}")


def info(msg: str) -> None:
    con.print(f"[cyan][*][/cyan] {msg}")


def warn(msg: str) -> None:
    con.print(f"[yellow][!][/yellow] {msg}")


def err(msg: str) -> None:
    con.print(f"[red][-][/red] {msg}")

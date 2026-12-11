"""Generate a Markdown audit brief from a Relate store.

    python3 -m auditgraph.report --db data/audit.rl

Everything in the brief comes from graph queries against the store —
the Q4/Q5/Q6 showcase queries (auditgraph.query) plus three fixed
summary statements below. No source files are read, nothing is
hand-written per project: point it at any store AuditGraph ingested.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from auditgraph import query

# Fixed summary statements (literals; only $kind is a parameter value).
NODE_COUNTS = (
    "MATCH (n) RETURN labels(n) AS labels, count(*) AS c"
)
REL_COUNTS = (
    "MATCH ()-[r]->() RETURN type(r) AS rel, count(*) AS c"
)
SINK_KINDS = (
    "MATCH (s:Sink) RETURN s.kind AS kind ORDER BY kind"
)
# Full chains to one sink kind, contract-qualified so a path that
# crosses a contract boundary reads as one. coalesce: Sink nodes carry
# `kind`, not `name`/`contract`.
SINK_PATHS = (
    "MATCH p=(entry:Function)-[:CALLS*1..5]->(f:Function)"
    "-[:HAS_SINK]->(s:Sink {kind: $kind}) "
    "RETURN DISTINCT [n IN nodes(p) | "
    "coalesce(n.contract + '.' + n.signature, n.kind)] AS path"
)
# Functions that own a sink directly (no caller needed to reach it).
SINK_OWNERS = (
    "MATCH (f:Function)-[:HAS_SINK]->(s:Sink {kind: $kind}) "
    "RETURN DISTINCT f.contract AS contract, f.signature AS signature "
    "ORDER BY contract, signature"
)


def _table(headers: list, rows: list) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "|" + "---|" * len(headers),
    ]
    for row in rows:
        lines.append("| " + " | ".join(str(c) for c in row) + " |")
    return "\n".join(lines)


def build_report(db_path: Path) -> str:
    """Return the Markdown audit brief for the store at ``db_path``."""
    node_counts = query.run_statement(db_path, NODE_COUNTS, {})
    rel_counts = query.run_statement(db_path, REL_COUNTS, {})
    total_nodes = sum(r["c"] for r in node_counts)
    total_rels = sum(r["c"] for r in rel_counts)

    attack = query.run_query(db_path, "attack-surface", {})["rows"]
    writers = query.run_query(db_path, "unprotected-writers", {})["rows"]
    findings = query.run_query(
        db_path, "findings-by-severity", {})["rows"]
    sink_kinds = [r["kind"] for r in
                  query.run_statement(db_path, SINK_KINDS, {})]

    out = []
    out.append("# AuditGraph report")
    out.append("")
    out.append(
        f"Generated from the Relate store `{db_path}` by graph queries "
        "only (`python3 -m auditgraph.report`). Slither found the "
        "facts; the graph connects them.")
    out.append("")
    out.append("## Store summary")
    out.append("")
    out.append(f"{total_nodes} nodes, {total_rels} relationships.")
    out.append("")
    out.append(_table(
        ["Node label", "Count"],
        [(r["labels"][0], r["c"]) for r in
         sorted(node_counts, key=lambda r: r["labels"][0])],
    ))
    out.append("")
    out.append(_table(
        ["Relationship", "Count"],
        [(r["rel"], r["c"]) for r in
         sorted(rel_counts, key=lambda r: r["rel"])],
    ))
    out.append("")
    out.append("## Attack surface (Q5)")
    out.append("")
    out.append(
        "Public/external entrypoints ranked by DISTINCT sink kinds "
        "reachable within 6 CALLS hops (the function itself included). "
        "CALLS edges cross contract boundaries.")
    out.append("")
    out.append(_table(
        ["Contract", "Entrypoint", "Sink kinds reachable", "Kinds"],
        [(r["contract"], f"`{r['signature']}`",
          r["sink_kinds_reachable"],
          ", ".join(r["sink_kinds"]) or "—") for r in attack],
    ))
    out.append("")
    out.append("## Paths to sinks")
    out.append("")
    for kind in sink_kinds:
        owners = query.run_statement(
            db_path, SINK_OWNERS, {"kind": kind})
        paths = query.run_statement(
            db_path, SINK_PATHS, {"kind": kind})
        chains = sorted(" → ".join(r["path"]) for r in paths)
        out.append(f"### `{kind}`")
        out.append("")
        out.append(
            "Owned by: " + ", ".join(
                f"`{r['contract']}.{r['signature']}`" for r in owners)
            + ".")
        out.append("")
        if chains:
            out.append("Entry paths:")
            out.append("")
            for chain in chains:
                out.append(f"- `{chain}`")
        else:
            out.append("No caller path — reachable only directly.")
        out.append("")
    out.append("## Unprotected writers (Q6)")
    out.append("")
    out.append(
        "Entrypoints with no modifiers that write state — anyone can "
        "call them. (A writer is not automatically a bug; it is where "
        "an auditor looks first.)")
    out.append("")
    if writers:
        out.append(_table(
            ["Contract", "Function", "Writes"],
            [(r["contract"], f"`{r['signature']}`", r["var"])
             for r in writers],
        ))
    else:
        out.append("None.")
    out.append("")
    out.append("## Findings by severity and CWE (Q4)")
    out.append("")
    out.append(
        "Only findings with a curated CWE mapping appear here; "
        "unmapped checks get no CWE edge (never invented).")
    out.append("")
    if findings:
        out.append(_table(
            ["Severity", "CWE", "Findings"],
            [(r["severity"], r["cwe"], r["findings"]) for r in findings],
        ))
    else:
        out.append("None.")
    out.append("")
    return "\n".join(out)


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="auditgraph.report",
        description="Print a Markdown audit brief from a Relate store.",
    )
    parser.add_argument("--db", required=True, help="Relate store path")
    args = parser.parse_args(argv)
    try:
        print(build_report(Path(args.db)))
    except Exception as exc:  # noqa: BLE001 - CLI reports and exits non-zero
        print(f"report failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""CLI wrapper for the AuditGraph showcase queries.

Reads the persistent Relate store and prints envelope JSON:
{"query": <name>, "columns": [...], "rows": [...]}.

No hand-rolled Cypher from user input: every query is a fixed,
parameterized statement; only the parameter VALUES come from argv.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Showcase queries (mirrored in auditgraph/queries.cypher).
# Deliberate deviations from the brief's raw forms, and why:
#  - Q1/Q2/Q3 return DISTINCT named properties (not whole nodes/paths):
#    the raw forms return one row per matching PATH, so Q1 returned 100+
#    rows (mostly duplicates, hitting the agent row cap) and Q3 showed
#    the same (caller, priv) pair twice with no way to tell why.
#  - Q1/Q2/Q3 also return the contract: function names are only unique
#    per contract, so a name-only match spans Vault and VaultSafe.
#    The contract column makes that visible instead of confusing.
#  - Q4 returns severity + CWE id + count (the brief's form grouped by
#    severity only and never showed the CWE).
QUERIES = {
    "blast-radius": (
        "MATCH (f:Function {name: $fn})-[:CALLS|READS|WRITES*1..4]-(x) "
        "RETURN DISTINCT x.contract AS contract, x.name AS name, "
        "labels(x) AS labels "
        "ORDER BY contract, name"
    ),
    "paths-to-sink": (
        "MATCH p=(entry:Function)-[:CALLS*1..5]->(f:Function)"
        "-[:HAS_SINK]->(s:Sink {kind: $kind}) "
        "RETURN DISTINCT entry.contract AS contract, entry.name AS entry, "
        "f.contract AS fn_contract, f.name AS fn, s.kind AS kind "
        "ORDER BY contract, entry, fn_contract, fn"
    ),
    "reach-privileged": (
        "MATCH p=(f:Function)-[:CALLS*1..6]->"
        "(priv:Function {name: $priv}) "
        "RETURN DISTINCT f.contract AS contract, f.name AS caller, "
        "priv.contract AS priv_contract, priv.name AS priv "
        "ORDER BY contract, caller, priv_contract"
    ),
    "findings-by-severity": (
        "MATCH (fd:Finding)-[:HAS_CWE]->(c:CWE) "
        "RETURN fd.severity AS severity, c.id AS cwe, "
        "count(*) AS findings "
        "ORDER BY severity, cwe"
    ),
    # Q5: every public/external entrypoint ranked by how many DISTINCT
    # sink kinds it can reach (itself included: CALLS*0..6). Min-hops is
    # deliberately not aggregated here — shortestPath per row fights the
    # grouping; reachable count + kinds is the ranking signal.
    "attack-surface": (
        "MATCH (e:Function {entrypoint: true}) "
        "OPTIONAL MATCH (e)-[:CALLS*0..6]->(f:Function)"
        "-[:HAS_SINK]->(s:Sink) "
        "RETURN e.contract AS contract, e.name AS entry, "
        "e.signature AS signature, "
        "count(DISTINCT s.kind) AS sink_kinds_reachable, "
        "collect(DISTINCT s.kind) AS sink_kinds "
        "ORDER BY sink_kinds_reachable DESC, contract, signature"
    ),
    # Q6: entrypoints anyone can call (no modifiers) that write state.
    "unprotected-writers": (
        "MATCH (f:Function {entrypoint: true})-[:WRITES]->(v:StateVar) "
        "WHERE size(f.modifiers) = 0 "
        "RETURN DISTINCT f.contract AS contract, f.name AS function, "
        "f.signature AS signature, v.name AS var "
        "ORDER BY contract, signature, var"
    ),
    # Q7: one risk row per contract.
    "contract-risk": (
        "MATCH (c:Contract) "
        "OPTIONAL MATCH (c)-[:DEFINES]->(f:Function) "
        "OPTIONAL MATCH (f)-[:HAS_SINK]->(s:Sink) "
        "OPTIONAL MATCH (fd:Finding)-[:AFFECTS]->(f) "
        "RETURN c.name AS contract, count(DISTINCT f) AS functions, "
        "count(DISTINCT s.kind) AS sink_kinds, "
        "collect(DISTINCT s.kind) AS sinks, "
        "count(DISTINCT fd) AS findings, "
        "count(DISTINCT CASE WHEN fd.severity = 'High' THEN fd END) "
        "AS high, "
        "count(DISTINCT CASE WHEN fd.severity = 'Medium' THEN fd END) "
        "AS medium, "
        "count(DISTINCT CASE WHEN fd.severity = 'Low' THEN fd END) "
        "AS low "
        "ORDER BY contract"
    ),
}

DEFAULTS = {
    "blast-radius": {"fn": "withdraw"},
    "paths-to-sink": {"kind": "call.value"},
    "reach-privileged": {"priv": "withdraw"},
    "findings-by-severity": {},
    "attack-surface": {},
    "unprotected-writers": {},
    "contract-risk": {},
}


def _to_jsonable(value):
    """Convert a relate-db driver value into plain JSON data."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {k: _to_jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        items = [_to_jsonable(v) for v in value]
        # collect(DISTINCT ...) order is engine-defined; sort string
        # lists so output (and tests) are deterministic.
        if all(isinstance(v, str) for v in items):
            items.sort()
        return items
    data = getattr(value, "data", None)
    if callable(data):
        try:
            return _to_jsonable(data())
        except Exception:
            pass
    properties = getattr(value, "properties", None)
    if isinstance(properties, dict):
        out = dict(properties)
        labels = getattr(value, "labels", None)
        if labels:
            out["_labels"] = list(labels)
        return _to_jsonable(out)
    return str(value)


def _row_to_jsonable(row) -> dict:
    if isinstance(row, dict):
        return {k: _to_jsonable(v) for k, v in row.items()}
    data = getattr(row, "data", None)
    if callable(data):
        return _to_jsonable(data())
    return {"value": _to_jsonable(row)}


def run_statement(db_path: Path, cypher: str, params: dict) -> list:
    """Run one fixed, parameterized Cypher statement; return row dicts.

    Used by auditgraph.report for store-summary counts. The statement is
    always a literal from this codebase — never built from user input.
    """
    import relate

    db = relate.connect(str(db_path))
    try:
        return [_row_to_jsonable(row) for row in db.execute(cypher, params)]
    finally:
        db.close()


def run_query(db_path: Path, name: str, params: dict) -> dict:
    """Run one showcase query and return {"query", "columns", "rows"}."""
    import relate

    if name not in QUERIES:
        raise ValueError(f"unknown query: {name}")
    db = relate.connect(str(db_path))
    try:
        cursor = db.execute(QUERIES[name], params)
        columns = list(cursor.description) if cursor.description else []
        # cursor.description holds (name, type_code, ...) tuples.
        columns = [c[0] for c in columns] if columns and isinstance(
            columns[0], (list, tuple)) else columns
        rows = [_row_to_jsonable(row) for row in cursor]
    finally:
        db.close()
    # Row order is the query's ORDER BY (Q5 is a ranking — do not re-sort).
    return {"query": name, "columns": columns, "rows": rows}


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="auditgraph.query",
        description="Run AuditGraph showcase queries against a Relate store.",
    )
    parser.add_argument("--db", required=True, help="Relate store path")
    sub = parser.add_subparsers(dest="query", required=True)

    p = sub.add_parser("blast-radius",
                       help="nodes within 4 hops of a function")
    p.add_argument("--fn", default="withdraw")
    p = sub.add_parser("paths-to-sink",
                       help="entry paths to a sink kind")
    p.add_argument("--kind", default="call.value")
    p = sub.add_parser("reach-privileged",
                       help="functions that can reach a privileged function")
    p.add_argument("--priv", default="withdraw")
    sub.add_parser("findings-by-severity",
                   help="findings grouped by severity and CWE")
    sub.add_parser("attack-surface",
                   help="entrypoints ranked by reachable sink kinds")
    sub.add_parser("unprotected-writers",
                   help="modifier-free entrypoints that write state")
    sub.add_parser("contract-risk",
                   help="one risk row per contract")
    sub.add_parser("all", help="run all 7 showcase queries with defaults")

    args = parser.parse_args(argv)
    try:
        if args.query == "all":
            out = {
                name: run_query(Path(args.db), name, DEFAULTS[name])
                for name in QUERIES
            }
            print(json.dumps(out, indent=2, default=str))
            return 0
        params = {
            k: v for k, v in vars(args).items()
            if k in ("fn", "kind", "priv")
        }
        print(json.dumps(
            run_query(Path(args.db), args.query, params),
            indent=2, default=str,
        ))
    except Exception as exc:  # noqa: BLE001 - CLI reports and exits non-zero
        print(f"query failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

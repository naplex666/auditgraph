"""Unified CLI: python3 -m auditgraph {ingest,query,report} ...

Each subcommand forwards its remaining arguments to that module's own
argparse, e.g.:
    python3 -m auditgraph ingest --project contracts/ --db /tmp/my.rl
    python3 -m auditgraph query --db data/audit.rl all
    python3 -m auditgraph report --db data/audit.rl
"""

from __future__ import annotations

import sys

from auditgraph import ingest, query, report

COMMANDS = {"ingest": ingest.main, "query": query.main,
            "report": report.main}


def main(argv: list | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in COMMANDS:
        print("usage: python3 -m auditgraph {ingest,query,report} ...",
              file=sys.stderr)
        return 2
    return COMMANDS[argv[0]](argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())

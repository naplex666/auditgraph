"""Ingest a Solidity project into a Relate graph store.

Source of truth — Slither only, no regex, no hand parsing of source.
One Slither Python-API compile per file yields both halves: structure
(contracts, functions, state variables, internal / high-level
cross-contract / library / low-level calls, reads/writes) and detector
findings (all detector classes registered, ``run_detectors()``).
Verified 12 Dec 2026: detector output is identical (same checks, same
counts) to the ``slither --json`` CLI on every shipped sample, at half
the compile cost. A file Slither cannot compile is skipped with a
stderr warning (real repos contain such files); ingest fails only if
every file fails.

Graph model (see auditgraph/schema.cypher):
  Contract -[:DEFINES]-> Function -[:CALLS]-> Function
  Function -[:READS|:WRITES]-> StateVar
  Function -[:HAS_SINK]-> Sink
  Finding -[:AFFECTS]-> Function, Finding -[:HAS_CWE]-> CWE

Function identity is (contract, signature) — ``signature`` is
``name(type1,type2)`` from Slither's ``fn.signature`` tuple — so overloads
are distinct nodes. Each Function also stores ``name``, ``modifiers``
(list), ``entrypoint`` (visibility public/external) and ``external``.
CALLS edges MERGE their target node (``ON CREATE SET external=true``), so
file processing order does not matter; when the defining file is ingested,
its node statement SETs ``external=false`` plus the full properties. A
target that is never defined in the ingested project (e.g. an interface
method) stays ``external=true`` with only name/contract/signature.
Finding AFFECTS edges match by (contract, name) because Slither detector
JSON names functions without parameter types — with overloads, a finding
may link to every overload of that name (documented in README limits).

Sink rules (all provable from Slither output):
  call.value      low-level ``call`` with value AND a reentrancy-eth or
                  arbitrary-send-eth finding on that function.
  delegatecall    low-level ``delegatecall`` AND a controlled-delegatecall
                  finding on that function.
  selfdestruct    a ``selfdestruct``/``suicide`` solidity call AND a
                  suicidal finding on that function.
  tx.origin       a tx-origin finding on that function.
  unprotected-init  Rule U1 (code fact, NOT a Slither detector — Slither
                  ships no detector for unprotected initializers):
                  a public/external function named ``initialize``/``init``
                  with no modifiers that writes a state variable named
                  ``owner`` or ``admin``.

CWE mapping is a small curated table of well-established mappings only.
Unknown checks get NO CWE edge — never invented.

Determinism: every collection is sorted; MERGE on natural keys makes
re-ingest idempotent. Finding ids are synthesized deterministically
(``slither:<check>:<contract>:<function>:<element>``) because Slither's
own ids are random UUIDs.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

# Curated CWE mappings (well-established only; anything else: no CWE edge).
CWE_MAP = {
    "reentrancy-eth": "CWE-841",
    "reentrancy-no-eth": "CWE-841",
    "controlled-delegatecall": "CWE-829",
}

# Checks that corroborate a value-carrying low-level call sink.
VALUE_CALL_CHECKS = {"reentrancy-eth", "arbitrary-send-eth"}

# Checks that corroborate the other code-fact sinks.
DELEGATECALL_CHECKS = {"controlled-delegatecall"}
SELFDESTRUCT_CHECKS = {"suicidal"}
TX_ORIGIN_CHECKS = {"tx-origin"}

INIT_FUNCTION_NAMES = {"initialize", "init"}
OWNER_VAR_NAMES = {"owner", "admin"}


class IngestError(RuntimeError):
    """Raised when Slither is missing or fails on an input file."""


def _ensure_local_bin_on_path() -> None:
    """Make sure ``~/.local/bin`` is on PATH for child processes.

    Slither (pip --user install) lives there, and Slither itself shells
    out to ``solc`` — which also lives there (solc-select). A fresh
    shell does not have ``~/.local/bin`` on PATH, so without this both
    the CLI call and the Python-API compile step fail to find them.
    Only the current process env is touched, and only once per call.
    """
    local_bin = str(Path.home() / ".local" / "bin")
    path = os.environ.get("PATH", "")
    if local_bin not in path.split(os.pathsep):
        os.environ["PATH"] = local_bin + os.pathsep + path


def _signature_str(fn) -> str:
    """``name(type1,type2)`` from Slither's ``fn.signature`` tuple.

    The tuple is (name, [param types], [return types]); return types are
    not part of the identity (Solidity overloads differ by params only).
    """
    name, params, _returns = fn.signature
    return f"{name}({','.join(params)})"


def _structure_for_file(sol_file: Path, sl=None,
                        project_mode: bool = False) -> dict:
    """Walk one file with the Slither Python API.

    Returns a dict: contract name -> {
        "file": str, "functions": {signature: {...}},
        "state_vars": {name: type},
    }
    Function info: name, signature, visibility, payable, modifiers,
    entrypoint, calls (as (contract, signature, name) triples — internal,
    high-level cross-contract and library calls merged), low_level_calls
    (function_name, has_value), has_selfdestruct, reads, writes.
    """
    try:
        from slither import Slither
        from slither.core.declarations.modifier import Modifier
        from slither.slithir.operations import (
            InternalCall,
            LowLevelCall,
            SolidityCall,
        )
    except ImportError as exc:  # pragma: no cover - environment error
        raise IngestError(
            "Slither Python API is not importable. Install Slither "
            "(pip install slither-analyzer) and retry."
        ) from exc

    if sl is None:
        sl = Slither(str(sol_file))
    contracts: dict = {}
    skip_dirs = {"node_modules", "lib", "out", "cache", "artifacts"}
    for contract in sorted(sl.contracts, key=lambda c: c.name):
        fname = contract.source_mapping.filename.relative
        if project_mode:
            # Framework compile: keep the project's own contracts,
            # skip dependency/build trees and anything outside it.
            # Use the absolute path: `relative` is relative to the
            # caller's cwd, not to the project, so it may start with
            # ".." for a perfectly in-project contract.
            abs_name = contract.source_mapping.filename.absolute
            try:
                rel_parts = Path(abs_name).resolve().relative_to(
                    sol_file.resolve()).parts
            except ValueError:
                continue
            if skip_dirs.intersection(rel_parts):
                continue
            fname = "/".join(rel_parts)
        elif Path(fname).name != sol_file.name:
            # Only contracts defined in this file (skip imported ones).
            continue
        funcs: dict = {}
        for fn in sorted(contract.functions, key=_signature_str):
            if getattr(fn, "is_constructor", False):
                continue
            calls = set()
            low_level = []
            has_selfdestruct = False
            for ir in fn.internal_calls:
                if isinstance(ir, InternalCall) and ir.function is not None:
                    target = ir.function
                    # Modifier invocations are InternalCalls to a Modifier
                    # object — they are not function-to-function calls.
                    if isinstance(target, Modifier):
                        continue
                    calls.add((target.contract.name,
                               _signature_str(target), target.name))
                elif isinstance(ir, SolidityCall):
                    callee = getattr(ir.function, "name", "") or ""
                    # Name carries the signature, e.g. "selfdestruct(address)".
                    if callee.split("(")[0] in ("selfdestruct", "suicide"):
                        has_selfdestruct = True
            # Cross-contract + library calls. Verified live on Slither
            # 0.11.6: high_level_calls is a list of (Contract, IR) tuples
            # (the IR may itself be a LibraryCall), while library_calls is
            # a list of LibraryCall objects directly. A library call shows
            # up in BOTH lists, so normalize to the IR and dedupe via set.
            for entry in list(fn.high_level_calls) + list(fn.library_calls):
                ir = entry[1] if isinstance(entry, tuple) else entry
                target = getattr(ir, "function", None)
                if target is None or isinstance(target, Modifier):
                    continue
                calls.add((target.contract.name,
                           _signature_str(target), target.name))
            for ll in fn.low_level_calls:
                if isinstance(ll, LowLevelCall):
                    low_level.append(
                        (ll.function_name, ll.call_value is not None)
                    )
            signature = _signature_str(fn)
            funcs[signature] = {
                "name": fn.name,
                "signature": signature,
                "visibility": str(fn.visibility),
                "payable": bool(fn.payable),
                "modifiers": sorted(m.name for m in fn.modifiers),
                "entrypoint": str(fn.visibility) in ("public", "external"),
                "calls": sorted(calls),
                "low_level_calls": sorted(set(low_level)),
                "has_selfdestruct": has_selfdestruct,
                "reads": sorted(v.name for v in fn.state_variables_read),
                "writes": sorted(v.name for v in fn.state_variables_written),
            }
        contracts[contract.name] = {
            "file": fname if project_mode else sol_file.name,
            "functions": funcs,
            "state_vars": {
                v.name: str(v.type)
                for v in sorted(
                    contract.state_variables, key=lambda v: v.name
                )
            },
        }
    if not contracts:
        raise IngestError(f"Slither found no contract in {sol_file}")
    return contracts


def _resolve_finding_function(det: dict, structure: dict) -> tuple | None:
    """Resolve a Slither detector to (contract, function), or None.

    Prefers the function element's parent contract; falls back to the
    node element's source file + function name.
    """
    file_to_contracts: dict[str, set] = {}
    fn_to_contracts: dict[str, set] = {}
    names_by_contract: dict[str, set] = {}
    for cname, cinfo in structure.items():
        file_to_contracts.setdefault(
            Path(cinfo["file"]).name, set()).add(cname)
        names = {finfo["name"] for finfo in cinfo["functions"].values()}
        names_by_contract[cname] = names
        for fname in names:
            fn_to_contracts.setdefault(fname, set()).add(cname)

    for el in det.get("elements", []):
        tsf = el.get("type_specific_fields", {}) or {}
        parent = tsf.get("parent") or {}
        if el.get("type") == "function" and parent.get("type") == "contract":
            return (parent.get("name"), el.get("name"))
        # Variable / node elements carry their enclosing function as parent.
        if parent.get("type") == "function":
            fname = parent.get("name")
            src = el.get("source_mapping") or {}
            fname_rel = src.get("filename_relative", "")
            if fname and fname_rel:
                for cname in sorted(
                    file_to_contracts.get(Path(fname_rel).name, set())
                ):
                    if fname in names_by_contract[cname]:
                        return (cname, fname)
            if fname and fn_to_contracts.get(fname):
                return (sorted(fn_to_contracts[fname])[0], fname)
        if el.get("type") == "function":
            name = el.get("name")
            if name and fn_to_contracts.get(name):
                return (sorted(fn_to_contracts[name])[0], name)
    return None


def _finding_id(det: dict, resolved: tuple | None, seen: dict) -> str:
    """Deterministic Finding id (Slither's own ids are random UUIDs)."""
    check = det.get("check", "unknown")
    if resolved:
        contract, fn = resolved
        element = ""
        for el in det.get("elements", []):
            if el.get("type") in ("function", "variable", "node"):
                element = el.get("name", "")
                break
        base = f"slither:{check}:{contract}:{fn}:{element}"
    else:
        element = ""
        src_file = ""
        for el in det.get("elements", []):
            element = el.get("name", "")
            src_file = Path(
                (el.get("source_mapping") or {}).get(
                    "filename_relative", "")
            ).name
            break
        base = f"slither:{check}:global:{src_file}:{element}"
    if base not in seen:
        seen[base] = 1
        return base
    seen[base] += 1
    return f"{base}#{seen[base]}"


def _sinks_for_function(
    cname: str, fname: str, finfo: dict, finding_checks: set
) -> set:
    """Apply the documented sink rules to one function."""
    sinks = set()
    low = finfo["low_level_calls"]
    if any(name == "call" and has_value for name, has_value in low):
        if finding_checks & VALUE_CALL_CHECKS:
            sinks.add("call.value")
    if any(name == "delegatecall" for name, _ in low):
        if finding_checks & DELEGATECALL_CHECKS:
            sinks.add("delegatecall")
    if finfo["has_selfdestruct"] and finding_checks & SELFDESTRUCT_CHECKS:
        sinks.add("selfdestruct")
    if finding_checks & TX_ORIGIN_CHECKS:
        sinks.add("tx.origin")
    # Rule U1: unprotected initializer (code fact, no Slither detector).
    if (
        fname in INIT_FUNCTION_NAMES
        and finfo["visibility"] in ("public", "external")
        and not finfo["modifiers"]
        and set(finfo["writes"]) & OWNER_VAR_NAMES
    ):
        sinks.add("unprotected-init")
    return sinks


def _analyze_file(sol_file: Path) -> tuple:
    """One compile -> (structure, detector findings) for one file."""
    _ensure_local_bin_on_path()
    try:
        from slither import Slither
        from slither.detectors import all_detectors
    except ImportError as exc:  # pragma: no cover - environment error
        raise IngestError(
            "Slither Python API is not importable. Install Slither "
            "(pip install slither-analyzer) and retry."
        ) from exc
    sl = Slither(str(sol_file))
    for name in dir(all_detectors):
        obj = getattr(all_detectors, name)
        if isinstance(obj, type):
            try:
                sl.register_detector(obj)
            except Exception:
                pass  # a detector that cannot register is not fatal
    detectors = [d for group in sl.run_detectors() for d in group]
    return _structure_for_file(sol_file, sl), detectors


FRAMEWORK_MARKERS = ("foundry.toml", "hardhat.config.js",
                     "hardhat.config.ts", "truffle-config.js")


def _analyze_framework_project(project: Path):
    """Single framework compile for a Foundry/Hardhat project dir.

    Returns (structure, detectors), or None when ``project`` is not a
    framework project (caller falls back to per-file compiles). One
    compile for the whole repo instead of one per file — per-file
    compiles of a framework repo recompile the project every time.
    """
    if not project.is_dir():
        return None
    if not any((project / m).exists() for m in FRAMEWORK_MARKERS):
        return None
    _ensure_local_bin_on_path()
    from slither import Slither
    from slither.detectors import all_detectors

    print(f"framework project: one compile for {project}",
          file=sys.stderr)
    sl = Slither(str(project))
    for name in dir(all_detectors):
        obj = getattr(all_detectors, name)
        if isinstance(obj, type):
            try:
                sl.register_detector(obj)
            except Exception:
                pass
    detectors = [d for group in sl.run_detectors() for d in group]
    structure = _structure_for_file(project, sl, project_mode=True)
    return structure, detectors


def build_statements(project: Path) -> list:
    """Run Slither over every .sol file in ``project`` and build Cypher.

    Returns a list of (cypher, params) tuples in deterministic order.
    ``project`` may be a single .sol file or a directory; directories are
    searched recursively (real repos nest contracts under contracts/src),
    skipping dependency/build trees that are not the project's own code.
    """
    if project.is_file():
        sol_files = [project]
    else:
        skip = {"node_modules", "lib", ".git", "out", "cache", "artifacts"}
        sol_files = sorted(
            p for p in project.rglob("*.sol")
            if not skip.intersection(p.relative_to(project).parts)
            and not any(part.startswith(".")
                        for part in p.relative_to(project).parts)
        )
    if not sol_files:
        raise IngestError(f"No .sol files found in {project}")

    statements: list = []
    seen_finding_ids: dict = {}

    batches = []
    framework = None
    try:
        framework = _analyze_framework_project(project)
    except Exception as exc:
        print(f"framework compile failed ({type(exc).__name__}: {exc}); "
              "falling back to per-file compiles", file=sys.stderr)
    if framework is not None:
        batches = [framework]
        sol_files = []
    failures = []
    for i, sol_file in enumerate(sol_files, 1):
        print(f"[{i}/{len(sol_files)}] {sol_file}", file=sys.stderr)
        try:
            batches.append(_analyze_file(sol_file))
        except Exception as exc:  # uncompilable file: skip, keep going
            failures.append((sol_file, exc))
            print(f"  skipped: {type(exc).__name__}: {exc}",
                  file=sys.stderr)
    for structure, detectors in batches:
        if True:

            # Index findings per (contract, function) for sink rules.
            checks_by_fn: dict[tuple, set] = {}
            finding_rows = []
            for det in sorted(
                detectors, key=lambda d: (d.get("check", ""), d.get("id", ""))
            ):
                resolved = _resolve_finding_function(det, structure)
                fid = _finding_id(det, resolved, seen_finding_ids)
                if resolved:
                    checks_by_fn.setdefault(resolved, set()).add(
                        det.get("check", "")
                    )
                description = (det.get("description") or "").splitlines()
                title = (description[0].strip() if description else
                         det.get("check", ""))[:160]
                finding_rows.append(
                    (fid, det.get("impact", ""), title,
                     det.get("check", ""), resolved)
                )

            # --- nodes ---
            for cname in sorted(structure):
                cinfo = structure[cname]
                statements.append((
                    "MERGE (c:Contract {name: $name}) "
                    "SET c.file = $file",
                    {"name": cname, "file": cinfo["file"]},
                ))
                for vname in sorted(cinfo["state_vars"]):
                    statements.append((
                        "MERGE (v:StateVar {name: $name, contract: $contract}) "
                        "SET v.type = $type",
                        {"name": vname, "contract": cname,
                         "type": cinfo["state_vars"][vname]},
                    ))
                for signature in sorted(cinfo["functions"]):
                    finfo = cinfo["functions"][signature]
                    statements.append((
                        "MERGE (f:Function {contract: $contract, "
                        "signature: $signature}) "
                        "SET f.name = $name, "
                        "f.visibility = $visibility, "
                        "f.payable = $payable, "
                        "f.modifiers = $modifiers, "
                        "f.entrypoint = $entrypoint, "
                        "f.external = false",
                        {"name": finfo["name"], "contract": cname,
                         "signature": signature,
                         "visibility": finfo["visibility"],
                         "payable": finfo["payable"],
                         "modifiers": finfo["modifiers"],
                         "entrypoint": finfo["entrypoint"]},
                    ))
                    for sink in sorted(_sinks_for_function(
                        cname, finfo["name"], finfo,
                        checks_by_fn.get((cname, finfo["name"]), set()),
                    )):
                        statements.append((
                            "MERGE (s:Sink {kind: $kind})",
                            {"kind": sink},
                        ))

            # --- findings + CWE nodes ---
            for fid, severity, title, check, _resolved in finding_rows:
                statements.append((
                    "MERGE (fd:Finding {id: $id}) "
                    "SET fd.severity = $severity, fd.title = $title, "
                    "fd.detector = $detector",
                    {"id": fid, "severity": severity, "title": title,
                     "detector": check},
                ))
                if check in CWE_MAP:
                    statements.append((
                        "MERGE (w:CWE {id: $id})",
                        {"id": CWE_MAP[check]},
                    ))

            # --- relationships ---
            for cname in sorted(structure):
                cinfo = structure[cname]
                for signature in sorted(cinfo["functions"]):
                    finfo = cinfo["functions"][signature]
                    statements.append((
                        "MATCH (c:Contract {name: $contract}), "
                        "(f:Function {contract: $contract, "
                        "signature: $signature}) "
                        "MERGE (c)-[:DEFINES]->(f)",
                        {"contract": cname, "signature": signature},
                    ))
                    for target_contract, target_sig, target_name in \
                            finfo["calls"]:
                        # MERGE the target so processing order does not
                        # matter: a cross-contract target defined in a
                        # later file starts as external=true and is
                        # completed (external=false) by its own node
                        # statement when that file is ingested.
                        statements.append((
                            "MATCH (a:Function {contract: $ac, "
                            "signature: $asig}) "
                            "MERGE (b:Function {contract: $bc, "
                            "signature: $bsig}) "
                            "ON CREATE SET b.name = $bname, "
                            "b.external = true "
                            "MERGE (a)-[:CALLS]->(b)",
                            {"ac": cname, "asig": signature,
                             "bc": target_contract, "bsig": target_sig,
                             "bname": target_name},
                        ))
                    for vname in finfo["reads"]:
                        if vname not in cinfo["state_vars"]:
                            continue
                        statements.append((
                            "MATCH (f:Function {contract: $contract, "
                            "signature: $signature}), "
                            "(v:StateVar {name: $vname, contract: $contract}) "
                            "MERGE (f)-[:READS]->(v)",
                            {"signature": signature, "contract": cname,
                             "vname": vname},
                        ))
                    for vname in finfo["writes"]:
                        if vname not in cinfo["state_vars"]:
                            continue
                        statements.append((
                            "MATCH (f:Function {contract: $contract, "
                            "signature: $signature}), "
                            "(v:StateVar {name: $vname, contract: $contract}) "
                            "MERGE (f)-[:WRITES]->(v)",
                            {"signature": signature, "contract": cname,
                             "vname": vname},
                        ))
                    for sink in sorted(_sinks_for_function(
                        cname, finfo["name"], finfo,
                        checks_by_fn.get((cname, finfo["name"]), set()),
                    )):
                        statements.append((
                            "MATCH (f:Function {contract: $contract, "
                            "signature: $signature}), "
                            "(s:Sink {kind: $kind}) "
                            "MERGE (f)-[:HAS_SINK]->(s)",
                            {"signature": signature, "contract": cname,
                             "kind": sink},
                        ))
            for fid, _sev, _title, check, resolved in finding_rows:
                if resolved:
                    contract, fname = resolved
                    statements.append((
                        "MATCH (fd:Finding {id: $id}), "
                        "(f:Function {name: $name, contract: $contract}) "
                        "MERGE (fd)-[:AFFECTS]->(f)",
                        {"id": fid, "name": fname, "contract": contract},
                    ))
                if check in CWE_MAP:
                    statements.append((
                        "MATCH (fd:Finding {id: $id}), "
                        "(w:CWE {id: $cwe}) "
                        "MERGE (fd)-[:HAS_CWE]->(w)",
                        {"id": fid, "cwe": CWE_MAP[check]},
                    ))
    if failures and not batches:
        first_file, first_exc = failures[0]
        raise IngestError(
            f"Slither failed on every file (first: {first_file}: "
            f"{type(first_exc).__name__}: {first_exc})")
    if failures:
        print(f"warning: skipped {len(failures)} uncompilable file(s)",
              file=sys.stderr)
    return statements


def ingest(project: Path, db_path: Path) -> int:
    """Build (or rebuild) the Relate store at ``db_path`` from ``project``.

    Returns the number of Cypher statements executed.
    """
    import relate

    _ensure_local_bin_on_path()
    statements = build_statements(project)
    db = relate.connect(str(db_path))
    try:
        try:
            for cypher, params in statements:
                db.execute(cypher, params)
            db.commit()
        except Exception:
            db.rollback()
            raise
    finally:
        db.close()
    return len(statements)


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="auditgraph.ingest",
        description="Ingest a Solidity project into a Relate graph store.",
    )
    parser.add_argument("--project", required=True,
                        help="Solidity file or directory of .sol files")
    parser.add_argument("--db", required=True,
                        help="Relate store path (single .rl file)")
    args = parser.parse_args(argv)
    try:
        count = ingest(Path(args.project), Path(args.db))
    except IngestError as exc:
        print(f"ingest failed: {exc}", file=sys.stderr)
        return 1
    print(f"ingested {count} statements into {args.db}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

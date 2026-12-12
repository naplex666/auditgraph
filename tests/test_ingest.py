"""Tests for auditgraph.ingest: Slither JSON + API -> Relate store.

Builds a fresh store from data/samples in a temp dir (real Slither run,
real Relate engine) and asserts exact node/relationship counts plus the
hand-checked security facts: the reentrancy path exists in Vault and
does NOT exist in VaultSafe (the negative control), and the v2
cross-contract path HarvestRouter.harvest -> VaultCore.withdraw exists.
"""

import tempfile
import unittest
from pathlib import Path

import relate

from auditgraph import ingest

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "data" / "samples"


def _scalar(db_path, cypher, params=None):
    db = relate.connect(str(db_path))
    try:
        rows = list(db.execute(cypher, params or {}))
        return rows[0]["c"] if rows else 0
    finally:
        db.close()


def _rows(db_path, cypher, params=None):
    db = relate.connect(str(db_path))
    try:
        return [dict(r) for r in db.execute(cypher, params or {})]
    finally:
        db.close()


class IngestTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="auditgraph-test-")
        cls.db = Path(cls._tmp.name) / "audit.rl"
        cls.statements = ingest.ingest(SAMPLES, cls.db)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_node_counts(self):
        expected = {
            # Vault, VaultSafe, FeeMath, VaultCore, HarvestRouter
            "Contract": 5,
            # Vault 7 + VaultSafe 3 + FeeMath 1 + VaultCore 4
            # + HarvestRouter 3 (constructors skipped, overloads distinct)
            "Function": 18,
            "StateVar": 10,  # Vault 3 + VaultSafe 2 + VaultCore 3 + Router 2
            "Sink": 5,
            "Finding": 23,   # Vault 11 + VaultSafe 4 + Protocol 8
            "CWE": 2,
        }
        for label, count in expected.items():
            got = _scalar(
                self.db,
                f"MATCH (n:{label}) RETURN count(n) AS c",
            )
            self.assertEqual(got, count, f"{label} count")

    def test_rel_counts(self):
        expected = {
            "DEFINES": 18,
            # 3 internal (Vault/VaultSafe drain+emergency) + 2
            # cross-contract (harvest overloads -> VaultCore.withdraw)
            # + 1 library (VaultCore.withdraw -> FeeMath.feeOf)
            "CALLS": 6,
            "READS": 14,
            "WRITES": 11,
            "HAS_SINK": 6,   # v1 five + VaultCore.withdraw call.value
            "AFFECTS": 18,
            "HAS_CWE": 3,
        }
        for rel, count in expected.items():
            got = _scalar(
                self.db,
                f"MATCH ()-[r:{rel}]->() RETURN count(r) AS c",
            )
            self.assertEqual(got, count, f"{rel} count")

    def test_reentrancy_path_exists_in_vault(self):
        rows = _rows(
            self.db,
            "MATCH p=(entry:Function {contract: 'Vault'})-[:CALLS*1..5]->"
            "(f:Function)-[:HAS_SINK]->(s:Sink {kind: 'call.value'}) "
            "RETURN entry.name AS entry, f.name AS fn",
        )
        got = {(r["entry"], r["fn"]) for r in rows}
        self.assertEqual(
            got,
            {("drain", "withdraw"), ("emergencyWithdraw", "withdraw")},
        )

    def test_guarded_contract_has_no_sink(self):
        rows = _rows(
            self.db,
            "MATCH (f:Function {contract: 'VaultSafe'})"
            "-[:HAS_SINK]->(s:Sink) RETURN f.name AS fn, s.kind AS kind",
        )
        self.assertEqual(rows, [])

    def test_guarded_contract_has_no_high_finding(self):
        got = _scalar(
            self.db,
            "MATCH (fd:Finding)-[:AFFECTS]->"
            "(f:Function {contract: 'VaultSafe'}) "
            "WHERE fd.severity IN ['High', 'Medium'] "
            "RETURN count(fd) AS c",
        )
        self.assertEqual(got, 0)

    def test_reentrancy_finding_links_cwe(self):
        rows = _rows(
            self.db,
            "MATCH (fd:Finding {detector: 'reentrancy-eth'})"
            "-[:AFFECTS]->(f:Function), "
            "(fd)-[:HAS_CWE]->(w:CWE) "
            "RETURN fd.severity AS severity, f.contract AS contract, "
            "f.name AS fn, w.id AS cwe",
        )
        got = {(r["severity"], r["contract"], r["fn"], r["cwe"])
               for r in rows}
        self.assertEqual(got, {
            ("High", "Vault", "withdraw", "CWE-841"),
            ("High", "VaultCore", "withdraw", "CWE-841"),
        })

    def test_all_vault_sinks_present(self):
        rows = _rows(
            self.db,
            "MATCH (f:Function {contract: 'Vault'})"
            "-[:HAS_SINK]->(s:Sink) "
            "RETURN f.name AS fn, s.kind AS kind",
        )
        got = {(r["fn"], r["kind"]) for r in rows}
        self.assertEqual(got, {
            ("withdraw", "call.value"),
            ("delegate", "delegatecall"),
            ("kill", "selfdestruct"),
            ("emergencyWithdraw", "tx.origin"),
            ("initialize", "unprotected-init"),
        })

    def test_cross_contract_calls_edge_exists(self):
        # v2: high_level_calls captured — both harvest overloads call
        # across the contract boundary into VaultCore.withdraw.
        rows = _rows(
            self.db,
            "MATCH (a:Function {contract: 'HarvestRouter'})"
            "-[:CALLS]->(b:Function {contract: 'VaultCore'}) "
            "RETURN a.signature AS a, b.signature AS b",
        )
        got = {(r["a"], r["b"]) for r in rows}
        self.assertEqual(got, {
            ("harvest(uint256)", "withdraw(uint256)"),
            ("harvest(address,uint256)", "withdraw(uint256)"),
        })

    def test_library_calls_edge_exists(self):
        rows = _rows(
            self.db,
            "MATCH (a:Function {contract: 'VaultCore', "
            "signature: 'withdraw(uint256)'})-[:CALLS]->"
            "(b:Function {contract: 'FeeMath'}) "
            "RETURN b.signature AS b",
        )
        self.assertEqual(rows, [{"b": "feeOf(uint256,uint256)"}])

    def test_overloads_are_distinct_nodes(self):
        rows = _rows(
            self.db,
            "MATCH (f:Function {contract: 'HarvestRouter', "
            "name: 'harvest'}) RETURN f.signature AS signature",
        )
        self.assertEqual(
            {r["signature"] for r in rows},
            {"harvest(uint256)", "harvest(address,uint256)"})

    def test_function_props_stored(self):
        rows = _rows(
            self.db,
            "MATCH (f:Function) WHERE f.signature IN "
            "['setOwner(address)', 'feeOf(uint256,uint256)', "
            "'harvest(uint256)'] "
            "RETURN f.contract AS contract, f.signature AS signature, "
            "f.modifiers AS modifiers, f.entrypoint AS entrypoint, "
            "f.external AS external",
        )
        got = {(r["contract"], r["signature"]):
               (tuple(r["modifiers"]), r["entrypoint"], r["external"])
               for r in rows}
        self.assertEqual(got, {
            ("VaultCore", "setOwner(address)"):
                (("onlyOwner",), True, False),
            ("FeeMath", "feeOf(uint256,uint256)"):
                ((), False, False),
            ("HarvestRouter", "harvest(uint256)"):
                ((), True, False),
        })

    def test_no_external_nodes_in_samples(self):
        # Every call target in the samples is defined in the samples.
        got = _scalar(
            self.db,
            "MATCH (f:Function {external: true}) RETURN count(f) AS c")
        self.assertEqual(got, 0)

    def test_reingest_is_idempotent(self):
        before_nodes = _scalar(self.db, "MATCH (n) RETURN count(n) AS c")
        before_rels = _scalar(
            self.db, "MATCH ()-[r]->() RETURN count(r) AS c")
        ingest.ingest(SAMPLES, self.db)
        self.assertEqual(
            _scalar(self.db, "MATCH (n) RETURN count(n) AS c"),
            before_nodes)
        self.assertEqual(
            _scalar(self.db, "MATCH ()-[r]->() RETURN count(r) AS c"),
            before_rels)


class NestedProjectTest(unittest.TestCase):
    """Real repos nest contracts; ingest must recurse, skipping deps."""

    def test_recursive_discovery_skips_dependency_trees(self):
        import shutil
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "contracts" / "core").mkdir(parents=True)
            (root / "node_modules" / "dep").mkdir(parents=True)
            shutil.copy(SAMPLES / "Vault.sol",
                        root / "contracts" / "core" / "Vault.sol")
            shutil.copy(SAMPLES / "VaultSafe.sol",
                        root / "node_modules" / "dep" / "VaultSafe.sol")
            db = root / "nested.rl"
            ingest.ingest(root, db)
            contracts = _scalar(
                db, "MATCH (c:Contract) RETURN count(c) AS c")
            self.assertEqual(contracts, 1)  # Vault only, dep skipped

    def test_uncompilable_file_is_skipped_not_fatal(self):
        import shutil
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            shutil.copy(SAMPLES / "VaultSafe.sol", root / "VaultSafe.sol")
            (root / "Broken.sol").write_text(
                "pragma solidity ^0.8.0; contract Broken { nope }")
            db = root / "mixed.rl"
            ingest.ingest(root, db)  # must not raise
            contracts = _scalar(
                db, "MATCH (c:Contract) RETURN count(c) AS c")
            self.assertEqual(contracts, 1)


if __name__ == "__main__":
    unittest.main()

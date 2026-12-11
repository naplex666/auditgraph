"""Tests for auditgraph.query: the 7 showcase queries, exact rows.

Builds a fresh store from data/samples in a temp dir and runs every
showcase query through auditgraph.query.run_query (real Relate engine).
Also checks auditgraph.report against the same store.
"""

import tempfile
import unittest
from pathlib import Path

from auditgraph import ingest, query, report

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "data" / "samples"


class QueryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="auditgraph-test-")
        cls.db = Path(cls._tmp.name) / "audit.rl"
        ingest.ingest(SAMPLES, cls.db)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_blast_radius_withdraw(self):
        out = query.run_query(self.db, "blast-radius", {"fn": "withdraw"})
        got = {(r["contract"], r["name"]) for r in out["rows"]}
        self.assertEqual(got, {
            ("Vault", "deposit"), ("Vault", "drain"),
            ("Vault", "emergencyWithdraw"), ("Vault", "initialize"),
            ("Vault", "kill"), ("Vault", "withdraw"),
            ("Vault", "balances"), ("Vault", "initialized"),
            ("Vault", "owner"),
            ("VaultSafe", "deposit"), ("VaultSafe", "drain"),
            ("VaultSafe", "withdraw"), ("VaultSafe", "balances"),
            # v2: Protocol.sol joins the blast radius — VaultCore
            # withdraw is itself named withdraw, FeeMath.feeOf is its
            # library callee, HarvestRouter.harvest its cross-contract
            # caller (reading the `core` state var).
            ("VaultCore", "deposit"), ("VaultCore", "setFeeBps"),
            ("VaultCore", "withdraw"), ("VaultCore", "balances"),
            ("VaultCore", "feeBps"),
            ("FeeMath", "feeOf"),
            ("HarvestRouter", "harvest"), ("HarvestRouter", "core"),
        })
        self.assertEqual(len(out["rows"]), 21)

    def test_blast_radius_unknown_function(self):
        out = query.run_query(self.db, "blast-radius", {"fn": "nope"})
        self.assertEqual(out["rows"], [])

    def test_paths_to_sink_call_value(self):
        out = query.run_query(
            self.db, "paths-to-sink", {"kind": "call.value"})
        got = {(r["contract"], r["entry"], r["fn_contract"], r["fn"],
                r["kind"]) for r in out["rows"]}
        self.assertEqual(got, {
            ("Vault", "drain", "Vault", "withdraw", "call.value"),
            ("Vault", "emergencyWithdraw", "Vault", "withdraw",
             "call.value"),
            # v2: the path crosses a contract boundary.
            ("HarvestRouter", "harvest", "VaultCore", "withdraw",
             "call.value"),
        })

    def test_paths_to_sink_delegatecall_has_no_entry(self):
        # Nobody calls delegate(), so no entry path exists to that sink.
        out = query.run_query(
            self.db, "paths-to-sink", {"kind": "delegatecall"})
        self.assertEqual(out["rows"], [])

    def test_reach_privileged_withdraw(self):
        out = query.run_query(
            self.db, "reach-privileged", {"priv": "withdraw"})
        got = {(r["contract"], r["caller"], r["priv_contract"],
                r["priv"]) for r in out["rows"]}
        self.assertEqual(got, {
            ("Vault", "drain", "Vault", "withdraw"),
            ("Vault", "emergencyWithdraw", "Vault", "withdraw"),
            ("VaultSafe", "drain", "VaultSafe", "withdraw"),
            ("HarvestRouter", "harvest", "VaultCore", "withdraw"),
        })

    def test_findings_by_severity(self):
        out = query.run_query(self.db, "findings-by-severity", {})
        got = {(r["severity"], r["cwe"], r["findings"])
               for r in out["rows"]}
        self.assertEqual(got, {
            ("High", "CWE-829", 1),
            ("High", "CWE-841", 2),  # Vault + VaultCore reentrancy
        })

    def test_attack_surface(self):
        out = query.run_query(self.db, "attack-surface", {})
        got = [(r["contract"], r["signature"],
                r["sink_kinds_reachable"], tuple(r["sink_kinds"]))
               for r in out["rows"]]
        # Exact rows in ranked order (17 entrypoints; the internal
        # FeeMath.feeOf is not an entrypoint and must not appear).
        self.assertEqual(got, [
            ("Vault", "emergencyWithdraw(uint256)", 2,
             ("call.value", "tx.origin")),
            ("HarvestRouter", "harvest(address,uint256)", 1,
             ("call.value",)),
            ("HarvestRouter", "harvest(uint256)", 1, ("call.value",)),
            ("Vault", "delegate(address,bytes)", 1, ("delegatecall",)),
            ("Vault", "drain()", 1, ("call.value",)),
            ("Vault", "initialize(address)", 1, ("unprotected-init",)),
            ("Vault", "kill()", 1, ("selfdestruct",)),
            ("Vault", "withdraw(uint256)", 1, ("call.value",)),
            ("VaultCore", "withdraw(uint256)", 1, ("call.value",)),
            ("HarvestRouter", "setTreasury(address)", 0, ()),
            ("Vault", "deposit()", 0, ()),
            ("VaultCore", "deposit()", 0, ()),
            ("VaultCore", "setFeeBps(uint256)", 0, ()),
            ("VaultCore", "setOwner(address)", 0, ()),
            ("VaultSafe", "deposit()", 0, ()),
            ("VaultSafe", "drain()", 0, ()),
            ("VaultSafe", "withdraw(uint256)", 0, ()),
        ])

    def test_unprotected_writers(self):
        out = query.run_query(self.db, "unprotected-writers", {})
        got = {(r["contract"], r["signature"], r["var"])
               for r in out["rows"]}
        self.assertEqual(got, {
            ("HarvestRouter", "setTreasury(address)", "treasury"),
            ("Vault", "deposit()", "balances"),
            ("Vault", "initialize(address)", "initialized"),
            ("Vault", "initialize(address)", "owner"),
            ("Vault", "withdraw(uint256)", "balances"),
            ("VaultCore", "deposit()", "balances"),
            ("VaultCore", "setFeeBps(uint256)", "feeBps"),
            ("VaultCore", "withdraw(uint256)", "balances"),
            ("VaultSafe", "deposit()", "balances"),
            ("VaultSafe", "withdraw(uint256)", "balances"),
        })
        # Guarded contrast: setOwner has onlyOwner, so it is absent.
        self.assertNotIn(
            ("VaultCore", "setOwner(address)", "owner"), got)

    def test_contract_risk(self):
        out = query.run_query(self.db, "contract-risk", {})
        got = [(r["contract"], r["functions"], r["sink_kinds"],
                tuple(r["sinks"]), r["findings"], r["high"],
                r["medium"], r["low"]) for r in out["rows"]]
        self.assertEqual(got, [
            ("FeeMath", 1, 0, (), 0, 0, 0, 0),
            ("HarvestRouter", 3, 0, (), 1, 0, 0, 1),
            ("Vault", 7, 5,
             ("call.value", "delegatecall", "selfdestruct",
              "tx.origin", "unprotected-init"), 10, 3, 1, 3),
            ("VaultCore", 4, 1, ("call.value",), 5, 1, 0, 3),
            ("VaultSafe", 3, 0, (), 2, 0, 0, 1),
        ])

    def test_report_contains_cross_contract_path(self):
        text = report.build_report(self.db)
        self.assertIn("63 nodes, 76 relationships", text)
        self.assertIn(
            "HarvestRouter.harvest(uint256) → "
            "VaultCore.withdraw(uint256) → call.value", text)
        self.assertIn(
            "HarvestRouter.harvest(address,uint256) → "
            "VaultCore.withdraw(uint256) → call.value", text)
        self.assertIn("## Attack surface (Q5)", text)
        self.assertIn("## Unprotected writers (Q6)", text)


if __name__ == "__main__":
    unittest.main()

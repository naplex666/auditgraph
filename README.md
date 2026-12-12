# AuditGraph

[![tests](https://github.com/naplex666/auditgraph/actions/workflows/test.yml/badge.svg)](https://github.com/naplex666/auditgraph/actions/workflows/test.yml)

Point AuditGraph at a Solidity repo and it builds a portable, queryable attack-path graph in a single `.rl` file — then any coding agent can ask "what can reach this sink?" in Cypher over MCP. Attack paths cross contract boundaries: in the shipped sample, `HarvestRouter.harvest(uint256) → VaultCore.withdraw(uint256) → call.value` is one graph traversal, not something an auditor has to hold in their head.

## Judge quickstart (60 seconds)

Prerequisites: Python 3.10+, Relate CLI v1.1.0, `relate-db` 1.1.0, Slither 0.11.6 + solc. No other runtime dependencies (stdlib + `relate-db` only).

```bash
./scripts/build_store.sh                                   # schema -> Slither -> ingest -> data/audit.rl
python3 -m auditgraph.query --db data/audit.rl all         # all 7 showcase queries
python3 -m auditgraph.report --db data/audit.rl            # Markdown audit brief (examples/REPORT.md)
python3 -m unittest discover -s tests -v                   # 25 tests, real Slither + real Relate
./scripts/serve.sh                                         # Bolt 7687, HTTP 7474, MCP 7475 (loopback)
# then open viewer/index.html (cd viewer && python3 -m http.server 8000),
# paste the token from data/audit.rl.auth-token, Load full graph, click a Function.
```

Ingest your own project instead of the samples (directories are searched
recursively; `node_modules/`, `lib/`, and build trees are skipped):

```bash
python3 -m auditgraph.ingest --project path/to/your/contracts --db /tmp/my.rl
# unified CLI also works: python3 -m auditgraph {ingest,query,report} ...
```

![AuditGraph viewer: the full 63-node attack-path graph served from data/audit.rl](docs/viewer-graph.png)

![AuditGraph viewer: Q5 attack-surface ranking, 17 entrypoints](docs/viewer-attack-surface.png)

## Use case

Auditors don't need another list of findings. They need to know **how a finding is reached**: which entry-point functions can call into a vulnerable function — including across contract boundaries — what state that function touches, and what dangerous sink sits at the end of the path. Today that reasoning lives in the auditor's head, or in a pile of Slither output.

AuditGraph connects Slither's facts into a graph and answers path questions directly:

- **Q1 Blast radius** — everything within 4 hops of a function (callers, callees, state read/written).
- **Q2 Paths to a sink** — every entry path to `call.value`, `delegatecall`, `selfdestruct`, `tx.origin`, or an unprotected initializer.
- **Q3 Who can reach a privileged function** — all callers, transitively.
- **Q4 Findings by severity and CWE** — what Slither found, grouped.
- **Q5 Attack surface** — every public/external entrypoint ranked by how many distinct sink kinds it can reach.
- **Q6 Unprotected writers** — entrypoints with no modifiers that write state: anyone can call them.
- **Q7 Contract risk** — one row per contract: functions, owned sink kinds, findings by severity.

The demo ships three samples: `Vault` (deliberately vulnerable), `VaultSafe` (the guarded negative control — checks-effects-interactions, no delegatecall, no selfdestruct, no `tx.origin`, no initializer), and `Protocol` (multi-contract: `HarvestRouter.harvest()` — public, no modifier, in two overloads — calls `VaultCore.withdraw()`, which has a real Slither reentrancy-eth High and a `call.value` sink; `VaultCore.setFeeBps()` is an unprotected state writer, `VaultCore.setOwner()` the `onlyOwner`-guarded contrast, and `FeeMath` a library callee). Slither finds High reentrancy in `Vault` and `VaultCore`, none in `VaultSafe`; the graph shows why, and who can reach it.

## Architecture

```mermaid
flowchart LR
    SOL["Solidity repo<br/>data/samples/*.sol"] --> SLITHER["Slither 0.11.6<br/>detectors JSON + Python API"]
    SLITHER --> INGEST["auditgraph.ingest<br/>structure + findings + sink rules"]
    INGEST -->|"parameterized Cypher"| STORE[("data/audit.rl<br/>Relate single-file store")]
    STORE --> QUERY["auditgraph.query<br/>Q1-Q7 showcase queries"]
    STORE --> REPORT["auditgraph.report<br/>Markdown audit brief"]
    STORE --> SERVE["relate serve<br/>Bolt / HTTP / MCP"]
    SERVE --> VIEWER["viewer/index.html<br/>full-graph canvas + Q1-Q7"]
    SERVE --> AGENT["coding agent<br/>Cypher over MCP"]
```

## How it uses Relate

- Mode: **single file** (`data/audit.rl`)
- Why this mode: the whole audit graph is one file you can email, check into git, or hand to a judge, who can open it with `relate query`, serve it with `relate serve`, or load it in a browser via the WASM build. No server to install, no signup, no shared database — the audit travels with the repo it describes. In-memory mode would vanish when the process exits, so judges could not inspect it.
- What the graph models:
  - `(:Contract {name, file})` — a Solidity contract (or library).
  - `(:Function {contract, signature, name, visibility, payable, modifiers, entrypoint, external})` — identity is (contract, signature) where signature is `name(type1,type2)`, so overloads are distinct nodes and `Vault.withdraw` ≠ `VaultSafe.withdraw`. `modifiers` is a list property, `entrypoint` is true for public/external, `external` is true only for call targets never defined in the ingested project.
  - `(:StateVar {name, contract, type})` — state variables.
  - `(:Sink {kind})` — dangerous endpoints: `call.value`, `delegatecall`, `selfdestruct`, `tx.origin`, `unprotected-init`.
  - `(:Finding {id, severity, title, detector})` — one node per Slither detector hit, with a deterministic id (`slither:<check>:<contract>:<function>:<element>`, because Slither's own ids are random UUIDs).
  - `(:CWE {id})` — only for the curated mappings (reentrancy → CWE-841, controlled-delegatecall → CWE-829). Unknown checks get no CWE edge — never invented.
  - Relationships: `(Contract)-[:DEFINES]->(Function)`, `(Function)-[:CALLS]->(Function)` (internal, high-level cross-contract, and library calls), `(Function)-[:READS|:WRITES]->(StateVar)`, `(Function)-[:HAS_SINK]->(Sink)`, `(Finding)-[:AFFECTS]->(Function)`, `(Finding)-[:HAS_CWE]->(CWE)`.
  - CALLS edges MERGE their target node (`ON CREATE SET external=true`), so file processing order does not matter; the defining file's ingest completes the node and sets `external=false`.
  - Uniqueness constraints on the natural keys (see `auditgraph/schema.cypher`) make re-ingest idempotent.

How facts become sinks (all provable from Slither output — if a sink can't be proven, it isn't created):

- `call.value`: a low-level `call` with value **and** a reentrancy-eth / arbitrary-send-eth finding on that function.
- `delegatecall`: a low-level `delegatecall` **and** a controlled-delegatecall finding.
- `selfdestruct`: a `selfdestruct` call **and** a suicidal finding.
- `tx.origin`: a tx-origin finding on the function.
- `unprotected-init`: Rule U1 — a code fact, **not** a Slither detector (Slither ships none for this): a public/external function named `initialize`/`init`, with no modifiers, that writes `owner`/`admin`.

What AuditGraph is **not**: it is not an auditor and not a re-run of Slither. Slither finds facts; AuditGraph connects them and answers path questions.

## Setup and run

Notes:

- Slither exits 255 whenever findings exist (even Low ones) and still writes valid JSON with `"success": true`. Ingest ignores the exit code and trusts only the JSON `success` field.
- If Slither is missing or fails on an input file, ingest stops with an error. There is deliberately no regex fallback parser.
- `relate query` reads the same store read-only; the HTTP API and MCP need the token printed at serve time (also saved to `data/audit.rl.auth-token`, git-ignored).

### Verified outputs (11 Dec 2026, Relate v1.1.0, Slither 0.11.6)

Store contents after `scripts/build_store.sh` (141 statements ingested) — 63 nodes, 76 relationships:

| Nodes | | Relationships | |
|---|---|---|---|
| Contract | 5 | DEFINES | 18 |
| Function | 18 | CALLS | 6 |
| StateVar | 10 | READS | 14 |
| Sink | 5 | WRITES | 11 |
| Finding | 23 | HAS_SINK | 6 |
| CWE | 2 | AFFECTS | 18 |
| | | HAS_CWE | 3 |

```bash
python3 -m auditgraph.query --db data/audit.rl all
```

- **Q1 blast-radius (`--fn withdraw`) — 21 rows:** Vault deposit, drain, emergencyWithdraw, initialize, kill, withdraw, balances, initialized, owner; VaultSafe deposit, drain, withdraw, balances; VaultCore deposit, setFeeBps, withdraw, balances, feeBps; FeeMath feeOf; HarvestRouter harvest, core.
- **Q2 paths-to-sink (`--kind call.value`) — 3 rows:** `Vault.drain -> Vault.withdraw -> call.value`, `Vault.emergencyWithdraw -> Vault.withdraw -> call.value`, `HarvestRouter.harvest -> VaultCore.withdraw -> call.value` (crosses a contract boundary).
- **Q3 reach-privileged (`--priv withdraw`) — 4 rows:** Vault drain, Vault emergencyWithdraw, VaultSafe drain, HarvestRouter harvest (into VaultCore).
- **Q4 findings-by-severity — 2 rows:** `(High, CWE-829, 1)`, `(High, CWE-841, 2)`.
- **Q5 attack-surface — 17 rows** (every entrypoint; internal `FeeMath.feeOf` excluded). Top: `Vault.emergencyWithdraw(uint256)` reaches 2 sink kinds (`call.value`, `tx.origin`); both `HarvestRouter.harvest` overloads reach `call.value` across the contract boundary; all VaultSafe entrypoints reach 0.
- **Q6 unprotected-writers — 10 rows**, including `VaultCore.setFeeBps(uint256)` → `feeBps` and `HarvestRouter.setTreasury(address)` → `treasury`. `VaultCore.setOwner(address)` is absent — it has the `onlyOwner` modifier.
- **Q7 contract-risk — 5 rows:** FeeMath (1 fn, 0 sinks, 0 findings), HarvestRouter (3, 0, 1), Vault (7, 5 sink kinds, 10 findings, 3 High), VaultCore (4, 1, 5, 1 High), VaultSafe (3, 0, 2, 0 High).

Report: `python3 -m auditgraph.report --db data/audit.rl` prints the Markdown brief shipped as `examples/REPORT.md` — store summary, Q5 table, full entry paths per sink kind (both harvest overloads shown distinctly), Q6 table, Q4 table. Generated from graph queries only.

Tests: **25 tests, all passing** (`python3 -m unittest discover -s tests -v`, ~18 s, no PATH setup needed) — counts, cross-contract and library CALLS edges, overload identity, modifiers/entrypoint/external properties, guarded negative control, exact rows for Q1–Q7, report contents, idempotent re-ingest.

Server: `scripts/serve.sh` — HTTP Query API v2 returns **200** with Basic auth (`relate:<token>`), **401** without (verified for the viewer's full-graph node/edge queries and Q5); MCP endpoint returns 200 with auth, 401 without.

### Viewer (no build step, no npm)

1. `scripts/serve.sh` — start the server.
2. Copy the token from `data/audit.rl.auth-token` (the hex part after `relate:`) into the token field.
3. Serve the viewer folder and open it: `cd viewer && python3 -m http.server 8000`, then open http://localhost:8000.
4. **Load full graph** renders every node and edge on a canvas (force-directed layout in vanilla JS, colored by label: Contract/Function/StateVar/Sink/Finding/CWE, with legend). Hover a node or edge for its properties/type; click a Function node to highlight its paths to sinks, click empty space to reset.
5. Or pick a showcase query Q1–Q7 and click it — results render as a table, with a chain diagram for Q2/Q3. The page posts to the local HTTP Query API v2; the token is pasted by you, kept only in the page, sent only to localhost, and never written into any file.

## Where the data lives

- `data/audit.rl` — the prebuilt persistent store (single file, 94,208 bytes), generated by `scripts/build_store.sh` from the samples. Open it directly: `relate query --database data/audit.rl --mode envelope "MATCH (n) RETURN count(n)"`.
- `data/samples/Vault.sol` — deliberately vulnerable sample (reentrancy, unprotected init, delegatecall, selfdestruct, tx.origin).
- `data/samples/VaultSafe.sol` — guarded negative control (same shape, no findings above Low).
- `data/samples/Protocol.sol` — multi-contract sample: HarvestRouter (harvest overloads, unprotected setTreasury) → VaultCore (reentrancy withdraw, unprotected setFeeBps, onlyOwner setOwner) + FeeMath library.
- `examples/REPORT.md` — generated Markdown audit brief for the shipped store.
- `auditgraph/schema.cypher` — the schema + uniqueness constraints, applied by `build_store.sh`.
- `auditgraph/queries.cypher` — the 7 showcase queries.
- `auditgraph/ingest.py` — Slither JSON + Slither Python API → Cypher → Relate.
- `auditgraph/query.py` — CLI wrapper for the showcase queries (parameterized only — no Cypher is ever built from user input).
- `auditgraph/report.py` — Markdown audit brief from graph queries only.
- `tests/` — `test_ingest.py` (counts, cross-contract/library edges, overloads, props, guarded control, idempotent re-ingest) and `test_queries.py` (exact rows for Q1–Q7, report contents).

### Real-repo validation (12 Dec 2026)

Beyond the samples, ingest was run against a real Foundry periphery
repo (37 contracts of production Solidity, nested `contracts/` tree):
one framework compile, **16.5 s**, 1,835 statements, store of
**687 nodes / 1,158 relationships** (643 KB single file). Q5 ranked
211 entrypoints; Q2 found the value paths
`refundETH() -> _transferETH() -> call.value` and
`unwrapWETH9(...) -> _transferETH() -> call.value`. Framework projects
(Foundry/Hardhat) compile once for the whole repo; loose `.sol` trees
compile per file, skipping dependency/build directories and any file
Slither cannot compile (warned on stderr, never silently).

## Honest limits

- **One writer per store.** Relate is a single-process embedded engine: only one process may write a `.rl` file at a time. Concurrent writers are not supported — serve multi-client access over Bolt/HTTP/MCP instead.
- **The graph must fit in RAM.** The whole graph lives in memory while the process runs; very large repos need a server database (Neo4j/Aura), which Relate can pull from and push to over the same Cypher.
- **No auth on the store file itself.** Anyone with the `.rl` file can read it. The served endpoints use a generated token (Basic auth), and Bolt is bound to loopback only — never expose it beyond localhost without an authenticating proxy.
- **Findings are only as good as Slither.** AuditGraph connects Slither's output; it does not find bugs Slither misses, and the `unprotected-init` sink is a documented heuristic (Rule U1), not a Slither detector.
- **Finding→function linking is by name.** Slither's detector JSON names functions without parameter types, so AFFECTS edges match (contract, name): with overloads, a finding may link to every overload of that name, and sink rules see the same finding set per name. Function identity itself is signature-exact.
- **External call targets are stubs.** A call into a contract that is not part of the ingested project (e.g. an interface) creates a Function node with `external=true` and only name/contract/signature — no visibility, modifiers, or outgoing edges are invented for it.
- **Q5 ranks by reachable sink kinds, not distance.** Min-hops is not aggregated (shortestPath per row fights the grouping); use Q2 for the actual paths.
- **Relate is young (launched 11 Nov 2026).** Every Cypher statement in this repo was executed against the live Relate v1.1.0 engine and passes; Neo4j-server-only features (`SHOW DATABASES`, APOC, `db.schema.visualization()`) do not exist in Relate and are not used anywhere here.

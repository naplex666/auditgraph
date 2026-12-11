# AuditGraph report

Generated from the Relate store `data/audit.rl` by graph queries only (`python3 -m auditgraph.report`). Slither found the facts; the graph connects them.

## Store summary

63 nodes, 76 relationships.

| Node label | Count |
|---|---|
| CWE | 2 |
| Contract | 5 |
| Finding | 23 |
| Function | 18 |
| Sink | 5 |
| StateVar | 10 |

| Relationship | Count |
|---|---|
| AFFECTS | 18 |
| CALLS | 6 |
| DEFINES | 18 |
| HAS_CWE | 3 |
| HAS_SINK | 6 |
| READS | 14 |
| WRITES | 11 |

## Attack surface (Q5)

Public/external entrypoints ranked by DISTINCT sink kinds reachable within 6 CALLS hops (the function itself included). CALLS edges cross contract boundaries.

| Contract | Entrypoint | Sink kinds reachable | Kinds |
|---|---|---|---|
| Vault | `emergencyWithdraw(uint256)` | 2 | call.value, tx.origin |
| HarvestRouter | `harvest(address,uint256)` | 1 | call.value |
| HarvestRouter | `harvest(uint256)` | 1 | call.value |
| Vault | `delegate(address,bytes)` | 1 | delegatecall |
| Vault | `drain()` | 1 | call.value |
| Vault | `initialize(address)` | 1 | unprotected-init |
| Vault | `kill()` | 1 | selfdestruct |
| Vault | `withdraw(uint256)` | 1 | call.value |
| VaultCore | `withdraw(uint256)` | 1 | call.value |
| HarvestRouter | `setTreasury(address)` | 0 | — |
| Vault | `deposit()` | 0 | — |
| VaultCore | `deposit()` | 0 | — |
| VaultCore | `setFeeBps(uint256)` | 0 | — |
| VaultCore | `setOwner(address)` | 0 | — |
| VaultSafe | `deposit()` | 0 | — |
| VaultSafe | `drain()` | 0 | — |
| VaultSafe | `withdraw(uint256)` | 0 | — |

## Paths to sinks

### `call.value`

Owned by: `Vault.withdraw(uint256)`, `VaultCore.withdraw(uint256)`.

Entry paths:

- `HarvestRouter.harvest(address,uint256) → VaultCore.withdraw(uint256) → call.value`
- `HarvestRouter.harvest(uint256) → VaultCore.withdraw(uint256) → call.value`
- `Vault.drain() → Vault.withdraw(uint256) → call.value`
- `Vault.emergencyWithdraw(uint256) → Vault.withdraw(uint256) → call.value`

### `delegatecall`

Owned by: `Vault.delegate(address,bytes)`.

No caller path — reachable only directly.

### `selfdestruct`

Owned by: `Vault.kill()`.

No caller path — reachable only directly.

### `tx.origin`

Owned by: `Vault.emergencyWithdraw(uint256)`.

No caller path — reachable only directly.

### `unprotected-init`

Owned by: `Vault.initialize(address)`.

No caller path — reachable only directly.

## Unprotected writers (Q6)

Entrypoints with no modifiers that write state — anyone can call them. (A writer is not automatically a bug; it is where an auditor looks first.)

| Contract | Function | Writes |
|---|---|---|
| HarvestRouter | `setTreasury(address)` | treasury |
| Vault | `deposit()` | balances |
| Vault | `initialize(address)` | initialized |
| Vault | `initialize(address)` | owner |
| Vault | `withdraw(uint256)` | balances |
| VaultCore | `deposit()` | balances |
| VaultCore | `setFeeBps(uint256)` | feeBps |
| VaultCore | `withdraw(uint256)` | balances |
| VaultSafe | `deposit()` | balances |
| VaultSafe | `withdraw(uint256)` | balances |

## Findings by severity and CWE (Q4)

Only findings with a curated CWE mapping appear here; unmapped checks get no CWE edge (never invented).

| Severity | CWE | Findings |
|---|---|---|
| High | CWE-829 | 1 |
| High | CWE-841 | 2 |


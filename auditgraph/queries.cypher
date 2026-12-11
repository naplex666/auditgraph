// AuditGraph showcase queries (Cypher 25).
// Every statement below was executed against the live Relate engine
// (v1.1.0) and passes. Run them with, e.g.:
//   relate query --database data/audit.rl --mode envelope \
//     --param fn=withdraw < auditgraph/queries.cypher
// Or via the wrapper: python -m auditgraph.query --db data/audit.rl all
//
// NOTE on the brief's raw forms: Q1/Q2/Q3 in CODEX_BRIEF.md return whole
// nodes/paths and match functions by name only. Run verbatim, Q1 returns
// one row per matching path (100+ rows, mostly duplicates, hitting the
// agent row cap) and Q3 shows the same (caller, priv) pair twice with no
// way to tell why (two contracts share the function names). The shipped
// forms below return DISTINCT named properties plus the contract column
// instead — same traversals, readable output. The traversal itself is
// unchanged. Q5-Q7 (v2) use the entrypoint/modifiers properties stored
// at ingest; CALLS edges include cross-contract and library calls, so
// paths can cross contract boundaries (HarvestRouter -> VaultCore).

// Q1. Blast radius: everything within 4 hops of a function
// (callers, callees, state read/written, and their neighbours).
MATCH (f:Function {name: $fn})-[:CALLS|READS|WRITES*1..4]-(x) RETURN DISTINCT x.contract AS contract, x.name AS name, labels(x) AS labels ORDER BY contract, name;

// Q2. All entry paths to a sink of a given kind.
MATCH p=(entry:Function)-[:CALLS*1..5]->(f:Function)-[:HAS_SINK]->(s:Sink {kind: $kind}) RETURN DISTINCT entry.contract AS contract, entry.name AS entry, f.contract AS fn_contract, f.name AS fn, s.kind AS kind ORDER BY contract, entry, fn_contract, fn;

// Q3. Who can reach a privileged function?
MATCH p=(f:Function)-[:CALLS*1..6]->(priv:Function {name: $priv}) RETURN DISTINCT f.contract AS contract, f.name AS caller, priv.contract AS priv_contract, priv.name AS priv ORDER BY contract, caller, priv_contract;

// Q4. Findings by severity and CWE.
// (Brief's form grouped by severity only; this form also shows the CWE,
// which is the point of the query.)
MATCH (fd:Finding)-[:HAS_CWE]->(c:CWE) RETURN fd.severity AS severity, c.id AS cwe, count(*) AS findings ORDER BY severity, cwe;

// Q5. Attack surface: public/external entrypoints ranked by the number
// of DISTINCT sink kinds reachable within 6 CALLS hops (self included).
MATCH (e:Function {entrypoint: true}) OPTIONAL MATCH (e)-[:CALLS*0..6]->(f:Function)-[:HAS_SINK]->(s:Sink) RETURN e.contract AS contract, e.name AS entry, e.signature AS signature, count(DISTINCT s.kind) AS sink_kinds_reachable, collect(DISTINCT s.kind) AS sink_kinds ORDER BY sink_kinds_reachable DESC, contract, signature;

// Q6. Unprotected writers: entrypoints with no modifiers that write state.
MATCH (f:Function {entrypoint: true})-[:WRITES]->(v:StateVar) WHERE size(f.modifiers) = 0 RETURN DISTINCT f.contract AS contract, f.name AS function, f.signature AS signature, v.name AS var ORDER BY contract, signature, var;

// Q7. Contract risk: one row per contract — functions, owned sink
// kinds, findings by severity.
MATCH (c:Contract) OPTIONAL MATCH (c)-[:DEFINES]->(f:Function) OPTIONAL MATCH (f)-[:HAS_SINK]->(s:Sink) OPTIONAL MATCH (fd:Finding)-[:AFFECTS]->(f) RETURN c.name AS contract, count(DISTINCT f) AS functions, count(DISTINCT s.kind) AS sink_kinds, collect(DISTINCT s.kind) AS sinks, count(DISTINCT fd) AS findings, count(DISTINCT CASE WHEN fd.severity = 'High' THEN fd END) AS high, count(DISTINCT CASE WHEN fd.severity = 'Medium' THEN fd END) AS medium, count(DISTINCT CASE WHEN fd.severity = 'Low' THEN fd END) AS low ORDER BY contract;

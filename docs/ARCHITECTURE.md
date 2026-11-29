# Architecture

The original ABAC evaluator remains available at `/legacy/` with its original policy and revision tests. The new Terraform workflow is a separate model and database table, not an extension pretending ABAC rules are AWS IAM rules.

```text
Exact candidate JSON
  → Python strict parser + bounded Terraform profile
  → sanitized projection / explicit gaps / resource hashes
  → strict normalized-fact JSON
  → pinned Go helper + OPA prepared Rego query
  → source-bound findings + scoped exception states
  → bounded in-memory ticket
  → optimistic, immutable SQLite receipt
```

The Svelte/TypeScript interface uses CodeMirror for source inspection and editing. Main resource review and paired comparison panes have their own scroll regions. SUSE and Azeret Mono are bundled locally. There are no remote fonts, analytics requests or API keys.

`weave/plan.py` owns the Terraform profile, redaction and source paths. `internal/engine/contract.go` independently rejects missing or malformed normalized facts. The Go program evaluates a fixed embedded Rego module with OPA 1.23.0; no caller-supplied Rego is accepted. Capabilities are a pure built-in allowlist. Network, DNS, filesystem, environment and clock built-ins are unavailable.

The helper has a two-second context deadline; the Python process owner has a five-second timeout and kills/waits through `subprocess.run` on expiry. At most two helpers run concurrently. The loopback server has eight request threads and a 10-second absolute body-read deadline. Headers retain the standard library's idle timeout; this local tool is not designed as an internet-facing hardened service. Host/port, Origin, fetch-site, body size, duplicate keys and static asset paths are constrained.

The build script hashes every production Go/Rego file plus `go.mod` and `go.sum`, embeds that fingerprint with linker flags, and records the executable hash. Evaluation verifies current sources, the executable, its embedded fingerprint and the OPA version. A Go-only source edit cannot reuse an older helper merely because Rego stayed unchanged. The record is a local build-integrity check, not signed software supply-chain attestation.

Python also compares its startup pack identity with current disk files before and after evaluation. A source edit requires service restart, preventing a process from describing previously imported code using newer file hashes. Pack identity includes parser/normalizer/evaluation sources and the Go dependency inputs.

SQLite uses WAL, `synchronous=FULL`, bounded busy waiting and `BEGIN IMMEDIATE` for receipt publication. Reads hash-check stored payloads. The server does not trust a browser-supplied report: it retrieves its own ticket copy. Receipt history is immutable, while a failed stale save leaves the browser draft intact. The bounded ticket cache can evict old reports; that yields a clear re-evaluation instruction. A successfully persisted save can still be reconciled without its ticket.

The comparison identifies added/removed/retained rule/resource/statement findings from two evaluated candidates. It is not a deployed-state diff, a semantic proof of equivalent IAM policies, or a claimed cloud remediation outcome.

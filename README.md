# Policy Weave

A local Terraform plan-review workbench with actual **OPA/Rego**, strict unknown/sensitive-value handling, source-linked findings, scoped exceptions and immutable review receipts. The interface puts the selected policy beside its findings and compares two candidate resource projections.

Built around the explicit IaC, IAM/OIDC, policy automation and documentation duties in Ubisoftâ€™s [Cloud Security Specialist](https://toronto.ubisoft.com/wp-content/plugins/psl_smartrecruiters/download-job.php?identifier=744000164031149) role, Montreal, released 27 November 2026. The official posting is labeled mid/senior; this repository demonstrates a bounded local implementation, not equivalent work experience. [Verification and mapping](docs/job-source.json).

![Actual plan review](docs/screenshots/plan-review.jpg)

## What runs

- **Actual pinned OPA 1.23.0** in a Go helper, with a fixed Rego pack and a pure built-in allowlist. No arbitrary Rego, paid API or cloud account.
- **Real Terraform-generated examples:** Terraform 1.17.2 and AWS provider 6.74.0 plan authored HCL derived from the official AWS GitHub OIDC example. Exact source/license bytes, lockfile and original plan hashes are retained.
- **Six controls:** wildcard trust principals, exact OIDC audience/subject claims, wildcard Allow permissions, long-lived IAM keys, and world-open administrative ingress.
- **Explicit review gaps:** nested unknown/sensitive required fields, unsupported resource/action/provider shapes and unresolved role attachments cannot silently become a complete pass.
- **Traceable review:** resource and context hashes, source pointers, bounded exception expiry, stale-save conflicts, UUID retry reconciliation and hash-checked immutable SQLite receipts.
- **Preserved original project:** the deny-overrides ABAC evaluator and policy revision workflow remain at `/legacy/`, with all 16 original tests.

The baseline produces **5 findings and 2 review gaps**. The tightened candidate removes all 5 findings but retains the same 2 unknown attachment gaps. This is static review of submitted candidate documents, not effective IAM authorization, a deployed cloud security assessment or an authenticated approval system.

## Run locally

Use Python 3.13, Go 1.27.4 and Node.js 24:

```sh
python scripts/bootstrap.py
npm ci --prefix web
npm --prefix web run build
python run.py --port 8907 --db .runtime/review.sqlite3
```

Open `http://127.0.0.1:8907`. The server binds only loopback. Terraform is optional for regenerating the retained plans; uploaded JSON is never executed by Terraform. [Full commands and recovery](docs/RUNBOOK.md).

## Executed checks

- **37 Python tests** including all original tests: nested masks, null/missing/unsupported inputs, wildcard trust-action bypasses, integer CIDR coercion, scope/expiry bindings, a real request-body drip deadline, concurrent saves, immutable receipts and restart reconciliation.
- **Go tests** exercise the actual prepared OPA query, invalid fact shapes, wildcard-principal type handling, strict JSON and cancellation.
- An **independent Python oracle** agrees with actual OPA on **480 seeded controlled cases / 944 findings**, plus four invalid CLI inputs. It imports no application evaluator or normalizer code. [Retained report](evidence/rule-oracle.json).
- Actual Terraform re-planning reproduces both retained JSON documents **exactly except their generated timestamp**. [Execution report](evidence/terraform-reproduction.json).
- Source verification checks **20 exact hashed files** and independently reconstructs the upstream excerpt and every authored placeholder substitution.
- Svelte/TypeScript checks and the production bundle build pass. Actual browser CI covers startup, comparison, exceptions, save/download, two-tab conflict, reload, mobile and the legacy workflow; hosted results are separate from the local checks.

```sh
go test ./...
python -m unittest discover -s tests -v
python scripts/verify_sources.py
python scripts/verify_rules.py --cases 480
npm --prefix web run check
npm run check
```

## Running workflow evidence

These images are captures of the local application, not mockups. The screenshot manifest records hashes, dimensions and the reviewed source state.

<details>
<summary>Open the other nine running-workflow captures</summary>

**OIDC source and finding trace**

![OIDC source and finding trace](docs/screenshots/oidc-trace.jpg)

**Unresolved role-attachment review gaps**

![Unresolved role-attachment review gaps](docs/screenshots/review-gaps.jpg)

**Paired resource comparison**

![Paired resource comparison](docs/screenshots/comparison.jpg)

**Scoped local exception**

![Scoped local exception](docs/screenshots/exception.jpg)

**Immutable saved receipt**

![Immutable saved receipt](docs/screenshots/receipt.jpg)

**Actual stale-save rejection**

![Actual stale-save rejection](docs/screenshots/conflict.jpg)

**Published source provenance**

![Published source provenance](docs/screenshots/source.jpg)

**Narrow-screen review**

![Narrow-screen review](docs/screenshots/mobile.jpg)

**Preserved dark ABAC laboratory**

![Preserved dark ABAC laboratory](docs/screenshots/legacy.jpg)

</details>

The actual [browser session record](evidence/browser-session.json) describes the workflows, retained stale draft and capture context. Both native UI receipt downloads were independently reconciled against frozen plans and SQLite: [baseline with one exception](evidence/browser-oracle-1.json), [tightened candidate](evidence/browser-oracle-2.json).

## Read the implementation

[Evaluation contract](docs/CONTRACT.md) Â· [Architecture](docs/ARCHITECTURE.md) Â· [Source provenance and licenses](docs/PROVENANCE.md) Â· [Runbook](docs/RUNBOOK.md) Â· [Interview guide](docs/INTERVIEW.md) Â· [Original project documentation](docs/LEGACY.md)

The source code is MIT licensed. Retained upstream material and locally bundled SUSE/Azeret Mono fonts keep their original MIT, Apache-2.0 and SIL OFL licenses. No source dataset, example organization, controlled fault or local reviewer label is presented as a real customer deployment.

Hosted validation: [Windows and Linux checks](https://github.com/Michaelhoang8/policy-weave/actions/runs/46316023045) passed for source commit `5ddb4c0`. The actual Chromium workflow also passed; [retained report](evidence/hosted-browser.json).

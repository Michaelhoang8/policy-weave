# Policy Weave

**Did you lock the cloud?** Companies describe their cloud setup in code, and one careless line can let anyone in. Policy Weave reads that code before it goes live and says which doors are open, who could walk through them, and how to lock them.

![A street of six doors. Five are open. Each one is locked in turn and the light goes out.](docs/screenshots/doors.webp)

Open [`doors/index.html`](doors/index.html) in a browser. Click an open door, read what went wrong, lock it, then try your own Terraform plan. Nothing is uploaded.

| Door | What leaves it open |
| --- | --- |
| Front door | Any AWS account in the world may take on the role |
| Side entrance | GitHub sign-in passes aren't checked for who they were made for |
| Delivery door | Any project in the company can deploy, not just the right one |
| Store room | A tool that uploads files can also read or delete all of them |
| Key under the mat | A permanent password that never expires |
| Garden gate | Remote login is open to the whole internet |

**Stop a bad change in a pipeline.** The same checks run in a terminal and exit with an error if a door is open:

```sh
terraform show -json plan.out > plan.json
node doors/check.js plan.json --subject repo:me/app:ref:refs/heads/main
```

## The review desk

The full app is for teams that need a record of who approved what. It runs the same six rules in **Open Policy Agent**, the engine many companies use for this, and keeps a tamper-evident receipt of every review.

![The review desk showing a risky plan, the lines that cause trouble and what to fix](docs/screenshots/plan-review.jpg)

- **Compare two plans.** See which problems a fix removes and which are still there.
- **Allow an exception, but not forever.** It covers one rule on one resource and expires within a week.
- **Two people can't overwrite each other.** A second save on an outdated review is refused, and the draft is kept.
- **It admits what it can't see.** Values Terraform won't know until it runs are listed as gaps, so they never count as a pass.

<details>
<summary>How it is built and checked</summary>

- **Rules:** a fixed Rego pack run by OPA 1.23.0 inside a small Go program. No custom Rego, paid service or cloud account.
- **Examples:** Terraform 1.17.2 and AWS provider 6.74.0 made both plans from AWS's published GitHub sign-in example, with made-up account numbers. The exact source files and hashes are kept.
- **Result:** the risky plan has 5 findings and 2 gaps. The fixed plan has 0 findings and the same 2 gaps.
- **Independent check:** a separate Python version of the rules agrees with OPA on 480 generated cases (944 findings). The page's JavaScript agrees with that Python version too, and its plan reader agrees with the app's on hundreds of damaged plans.
- **Tests:** 41 Python tests, Go tests for the engine, and a real browser run through every step, on Linux and Windows.
- **Receipts:** stored in SQLite, checked by hash, and never edited.
- An earlier project on access rules is still available at `/legacy/`.

This reads a plan. It doesn't connect to a cloud account, and six rules on five kinds of resource can't prove that an account is safe.

</details>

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

[Evaluation contract](docs/CONTRACT.md) Â· [Architecture](docs/ARCHITECTURE.md) Â· [Source provenance and licenses](docs/PROVENANCE.md) Â· [Runbook](docs/RUNBOOK.md) Â Â· [Original project documentation](docs/LEGACY.md)

The source code is MIT licensed. Retained upstream material and locally bundled SUSE/Azeret Mono fonts keep their original MIT, Apache-2.0 and SIL OFL licenses. No source dataset, example organization, controlled fault or local reviewer label is presented as a real customer deployment.

Hosted validation: [Windows and Linux checks](https://github.com/Michaelhoang8/policy-weave/actions/runs/46316023045) passed for source commit `5ddb4c0`. The actual Chromium workflow also passed; [retained report](evidence/hosted-browser.json).

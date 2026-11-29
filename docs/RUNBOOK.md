# Run and verify

Requirements: Python 3.13, Go 1.27.4 and Node.js 24. No Python packages are needed for the application itself. Terraform 1.17.2 is optional for regenerating the already retained plans.

From the repository root:

```sh
python scripts/bootstrap.py
npm ci --prefix web
npm --prefix web run check
npm --prefix web run build
python run.py --port 8907 --db .runtime/review.sqlite3
```

If Go is not on PATH, use `python scripts/bootstrap.py --go /absolute/path/to/go`. Open `http://127.0.0.1:8907`. The server binds loopback only. `/legacy/` opens the original ABAC laboratory. `python run.py --legacy --port 8907` serves only that preserved workflow.

Baseline produces five configured findings and two unknown role-attachment gaps. Tightened produces zero findings and the same two gaps. Compare shows which rule/resource/statement findings changed while keeping those remaining gaps visible. Source panes are formatted projections; the full candidate editor holds exact submitted JSON. Uploaded plans never trigger Terraform or provider execution.

To retain a review, evaluate, choose a finding if an exception is needed, enter a reviewer label/reason/expiry and re-evaluate. Save a receipt with a note. Downloaded JSON includes evaluation time, plan hash, resource/context hashes, control selection, source pack, findings/gaps and exception states. A saved receipt is historical evidence, not current authorization. Draft inputs are deliberately not stored in browser local storage.

If another tab saves first, the stale save is rejected. Refresh history, review the new expected revision and retry. An identical save UUID can be reconciled after a lost response or server restart. An unsaved expired/evicted ticket requires a new evaluation. Keep the local SQLite files to retain receipts; stop the owned server with Ctrl+C before manually backing them up.

Run the checks:

```sh
go test ./...
python -m unittest discover -s tests -v
python scripts/verify_sources.py
python scripts/verify_rules.py --cases 480
npm run check
npm --prefix web run check
npm --prefix web run build
```

The source verifier works offline against exact retained files. The independent rule oracle runs actual OPA on 480 seeded controlled cases; it imports no application evaluator/normalizer modules. The CI workflow runs Windows/Linux checks and a real Chromium boot/comparison/exception/save/download/conflict/reload/mobile/legacy workflow. Browser CI has its own temporary database and owned server; it does not touch a retained demonstration database.

For an available browser environment:

```sh
python -m pip install -r requirements-dev.txt
python -m playwright install chromium
python scripts/browser_checks.py
```

For optional Terraform regeneration, install the official pinned Terraform 1.17.2 executable. The retained download record in `fixtures/plans/manifest.json` records the Windows archive hash and official checksum URL. Use the checksum for your own platform from that pinned release. No binary archive is committed.

```sh
python scripts/reproduce_plans.py --terraform /absolute/path/to/terraform
```

Provider initialization may download AWS provider 6.74.0. Generated temporary binaries, logs and regenerated JSON go under `.runtime/reproduced`. The script requires exact equality to retained plans apart from `timestamp` and writes its actual result to `evidence/terraform-reproduction.json`.

After Go/Rego/module edits, rerun `scripts/bootstrap.py`. After Python pack edits, restart the server. After frontend edits, rebuild `web/dist`. Stale build/source mismatches fail closed. Inspect the helper directly by piping `fixtures/facts/baseline.json` into `.runtime/policy-eval` (or `.exe` on Windows); the normalized facts are a separately documented internal contract, not Terraform JSON.

Formatting tools are pinned: Ruff 0.14.6, Prettier 3.6.2 with prettier-plugin-svelte 4.2.0, and the Go 1.27.4 `gofmt`. Generated source/license bytes are preserved rather than formatted.

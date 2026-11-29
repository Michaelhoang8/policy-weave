# Explain the project

“I built a local infrastructure-policy review tool around the kinds of reusable cloud controls described in a Ubisoft security role. I started with an official AWS GitHub OIDC trust example, retained its source and license, and generated two real Terraform plans locally with a pinned provider. The application normalizes a deliberately limited plan profile, runs actual OPA rules, and shows each finding beside the relevant source. I paid particular attention to things that can create false confidence: unknown Terraform fields, sensitive values, unsupported actions, stale exceptions and conflicting review saves. The result is a traceable review receipt, not a claim that a whole AWS account is secure.”

## Useful technical follow-ups

**Why is the tightened plan still “review required”?** It removes five guardrail findings, but Terraform leaves the role's inline-policy and managed-policy attachment fields unknown. The tool has no account connection to resolve them. Showing those two gaps is more accurate than declaring the plan approved.

**Is this an IAM simulator?** No. For example, a wildcard Allow still triggers the local guardrail even if a separate Deny or boundary would restrict effective access. I explicitly separate static control findings from AWS's full policy-evaluation logic.

**How did you verify the rules?** There are actual Go/OPA tests and a separate Python predicate oracle that imports none of the application evaluator code. It checks 480 seeded controlled cases. It also exercises wildcard principals, audience/subject lists, port boundaries and disabled controls. These are test fixtures, not observed customer policies.

**What did independent review catch?** Trust wildcard actions could have skipped an exact-action OIDC predicate, so unsupported trust actions now create gaps in both the Python and Go contracts. Python's IP-address library also accepts integers as addresses; the plan boundary now requires literal CIDR strings. The browser's first load exposed a Svelte proxy-clone error that static type checking missed; actual browser CI covers startup and the subsequent workflow.

**What makes the execution reproducible?** Pinned source commits, exact license/data hashes, pinned Terraform/provider/OPA/Go dependencies, a retained plan lockfile and a script that actually re-plans. The complete regenerated JSON matches except its timestamp. A helper fingerprint binds every production Go/Rego/module input; checking only the Rego hash would have missed stale Go validation code.

**How do exceptions work?** They bind one rule/resource to the full resource hash and the control/scope/source context. They have a bounded expiry and a reviewer label, which is not authentication. A changed resource or context invalidates the exception. Saved receipts remain historical at their evaluation timestamp, so an old receipt never means an exception is still active.

**How do concurrent saves work?** SQLite serializes publication with `BEGIN IMMEDIATE`. The expected revision prevents silent overwrite, while an identical UUID/content retry returns the original receipt even after a lost response or restart. The browser retains a rejected stale draft for review.

**What did you keep from the old project?** The original deny-overrides ABAC engine and immutable policy-revision workflow remain at `/legacy/`, with all original tests. They use a distinct model from the Terraform/OPA review.

## Keep the claims bounded

The job reference is a mid/senior role, not a claim of equivalent professional tenure. The repository demonstrates local implementation and testing. It has no deployed AWS account, cloud credentials, authenticated approval system, organization-wide policy rollout or measured risk reduction. The plan configurations are authored examples derived from licensed source material. Reviewers can inspect exact source, actual execution reports and real running screenshots.

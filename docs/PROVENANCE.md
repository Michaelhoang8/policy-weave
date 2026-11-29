# Sources, licenses and fixture boundaries

The upstream material is real published infrastructure/security example code. The project does not contain real cloud-account telemetry. Local candidate plans and adversarial variations are explicitly authored fixtures.

| Material | Origin and license | Retained proof |
| --- | --- | --- |
| GitHub OIDC trust example | [Official AWS credentials action](https://github.com/aws-actions/configure-aws-credentials/tree/4301ae5f0fe2aedb2a2daf8468f1ae9df53bbf06), MIT | Exact README/license bytes and immutable URLs in `sources/aws-actions/manifest.json` |
| IAM role/policy/OIDC examples | [terraform-aws-modules/terraform-aws-iam](https://github.com/terraform-aws-modules/terraform-aws-iam/tree/62153545fc113a8f1d6d3295cb919afff187433d), Apache-2.0 | Exact selected examples, README/license and source manifest |
| Local plan JSON | Authored HCL using the extracted upstream trust syntax; actual Terraform 1.17.2 and AWS provider 6.74.0 execution | Original generated JSON, provider lockfile, source/config hashes and `evidence/terraform-reproduction.json` |
| SUSE / Azeret Mono | [Google Fonts](https://github.com/google/fonts/tree/5026800714d07231937d92eb4cceabf06e05d74e), SIL OFL 1.1 | Exact TTF/OFL bytes and immutable URL/hash manifest under `web/public/fonts` |
| OPA | [Open Policy Agent](https://github.com/open-policy-agent/opa/tree/v1.23.0), Apache-2.0 | Pinned Go module/sum and source-bound local helper |

The first JSON fence in the official AWS action README is extracted independently. `sources/extraction.json` lists every placeholder substitution: example account, organization/repository names, immutable numeric IDs and branch. The original excerpt retains its placeholders. The local subject example is `repo:example-org@10001/example-repo@20002:ref:refs/heads/main`; these are authored identifiers, not ownership assertions. Current upstream documentation distinguishes newer immutable-ID subject formats from older repositories; the configured subject check accepts explicit exact strings instead of assuming one universal format.

The second upstream repository is retained as source reference, not claimed to have been deployed or exhaustively evaluated. Only the authored bounded HCL in `fixtures/terraform` generates the two executable candidate examples.

Terraform planning uses fake literal credentials, disables credential/account/metadata checks, disables refresh, and directs IAM/STS/EC2 endpoints to loopback port 9. The reproduction command additionally strips ambient AWS/TF variables, uses empty AWS configuration files and forces planning-phase HTTP proxies to loopback. It never calls `apply`. The recorded execution proves these local plans were generated; it is not a measured packet capture of zero network calls. Initial provider installation uses the public registry and verified dependency lockfile.

Reproduction compares complete plan JSON except the generated `timestamp`; exact original raw hashes are retained separately. Source hashes are not presented as proof of execution on another computer. Compiler/runtime binaries, Terraform provider caches and plan binaries remain ignored and are rebuilt/downloaded from pinned dependencies.

The job reference is Ubisoft's **Cloud Security Specialist**, Montreal, released **27 November 2026**, labeled **Mid-Senior Level** by the official API. Its employer PDF, application page and full official API response were verified on 29 November 2026. [Job provenance](job-source.json) retains URLs, API response hash, factual paraphrase and scope mapping; it does not claim a local raw job-text archive or that the role is junior. Relevant duties include reusable IaC security controls, OPA-style policy checks, Terraform, IAM/OIDC, automation and documentation. No employer was contacted.

Primary technical references: [Terraform JSON plan format](https://developer.hashicorp.com/terraform/internals/json-format), [OPA Terraform review](https://www.openpolicyagent.org/docs/terraform), and [AWS policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html). The bounded guardrails intentionally do not implement the complete AWS evaluation algorithm.

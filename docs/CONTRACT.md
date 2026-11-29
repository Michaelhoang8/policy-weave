# Evaluation contract

Policy Weave performs six fixed static guardrails. A result describes the submitted candidate document and a declared local scope. It is not an AWS authorization simulator, an authenticated approval, a deployment gate installed in an organization, or a statement about a live account.

## Input profile

The outer input is strict UTF-8 JSON, at most 1.5 MB, with unique keys, finite numbers and depth at most 32. Terraform `format_version` must be `1.2`. A plan must have 1–300 distinct resource changes. Errored plans are rejected; incomplete/deferred plans create a review gap.

Supported managed resources use the explicit `registry.terraform.io/hashicorp/aws` provider and one of these types:

| Type | Assessed fields |
| --- | --- |
| `aws_iam_role` | `assume_role_policy`; unknown/nonempty inline policies, managed attachments or permission boundaries create separate gaps |
| `aws_iam_policy`, `aws_iam_role_policy` | Explicit JSON `policy` document |
| `aws_iam_access_key` | Explicit user; any retained/planned key is flagged regardless of active status |
| `aws_vpc_security_group_ingress_rule` | Literal IPv4/IPv6 CIDR, protocol and relevant TCP/UDP port interval |

Create, update, no-op and either replacement order assess the candidate after-state. Delete-only entries are listed as excluded because they have no candidate after-state. Other types, modes, providers and action sequences are review gaps. These classifications are not silently dropped from the resource total.

IAM documents require version `2012-10-17`, 1–100 explicit statements and supported fields. `NotAction`, `NotResource`, `NotPrincipal`, unknown operators, missing/null required values and unsupported shapes cannot be evaluated as clear. Supported condition operators are `StringEquals`, `StringLike`, `ArnEquals`, `ArnLike`, `Bool`, `IpAddress`, and `NotIpAddress`; condition values are bounded strings/string arrays. The tool does not validate every AWS policy grammar rule or model conditions as effective authorization.

Trust actions are an exact bounded set: `sts:AssumeRole`, `sts:AssumeRoleWithWebIdentity`, `sts:AssumeRoleWithSAML`, `sts:TagSession`, and `sts:SetSourceIdentity`. Wildcard actions such as `*` or `sts:*`, case variants and mixed arrays containing unsupported actions produce gaps, including when a GitHub principal is present. They cannot bypass OIDC checks by producing a complete review.

For ingress, CIDR values must be explicit prefix strings, never integers, booleans or bare addresses. Host bits are canonicalized through `ipaddress`; the Go contract independently requires canonical prefixes. Exactly one literal IPv4 or IPv6 source is supported. Referenced security groups and prefix lists require separate review. TCP/UDP port intervals are explicit ordered integers in 0–65535. ICMP is outside the administrative-TCP finding; all-protocol ingress is included.

## Unknown and sensitive values

Nested `after_unknown` and `after_sensitive` masks contain only booleans, arrays and objects. Any true descendant under a required field makes it unassessable. Null or malformed masks are rejected. Shape mismatches with sensitive subtrees conservatively withhold the subtree.

Only a selected resource projection is retained. Sensitive-marked values are replaced with a visible marker. Variables, configuration and prior state are never copied into a receipt. The original full input contributes only its exact raw SHA-256. Hashes bind changes but are not encryption and do not make low-entropy secrets safe to submit. Unmarked secrets inside selected policy fields cannot be automatically recognized; use local sanitized material. The browser does not persist raw candidate drafts across reloads.

The source inspector displays a formatted, sanitized projection. It preserves integer values by formatting on the Python side. Paired comparison panes use these projections without changing submitted bytes. The full editor retains exact submitted text. Statement pointers distinguish an object-form `/Statement` from an array-form `/Statement/0`.

## Six guardrails

| Rule | Predicate |
| --- | --- |
| PW-IAM-001 | An Allow trust statement contains the literal wildcard principal `*`, directly or in a principal value list |
| PW-OIDC-001 | An Allow `sts:AssumeRoleWithWebIdentity` trust statement for the GitHub OIDC provider lacks a nonempty `StringEquals` audience list consisting only of the configured audience |
| PW-OIDC-002 | The same GitHub trust statement lacks nonempty `StringEquals` subjects consisting only of explicitly approved exact claims |
| PW-IAM-002 | An Allow permission statement contains `*` or `?` in an action, or literal `*` as a resource |
| PW-CRED-001 | A supported candidate contains an IAM access-key resource |
| PW-NET-001 | `0.0.0.0/0` or `::/0` permits all protocols, or a TCP interval containing a configured administrative port |

Permission checks are deliberately conservative: a separate Deny, boundary or condition does not erase a guardrail finding. Resource ARN patterns such as an S3 object prefix are not the same as literal all-resources `*`. This is a local control choice, not a universal secure/insecure classification.

## Completeness and dispositions

`guardrail_pass` means the enabled rules produced no findings on evaluated resources. `complete_for_profile` means there are no recorded review gaps. Disabled controls add gaps. An entirely unsupported input can have zero findings and still be `review-required` with zero assessed resources.

Unexcepted findings yield `blocked`; otherwise gaps yield `review-required`; otherwise remaining scoped exceptions yield `accepted-with-exceptions`; otherwise the result is `clear-under-profile`. No state is named "secure" or "AWS approved". Both retained Terraform examples have two unknown role-attachment gaps even though the tightened candidate removes all five baseline findings.

## Exceptions and receipts

An exception is scoped to one rule/resource pair, the full candidate resource SHA-256 and the evaluation-context SHA-256. Context includes the source pack, controls and declared audience/subjects/ports. A resource change, control/scope change or pack change invalidates the binding. Expiry must be strictly after evaluation time and no more than seven days ahead. Expired, excessive-window and stale bindings remain visible and do not suppress blockers. Reviewer names are labels, not authenticated identities.

Evaluation tickets hold owned report copies for 15 minutes, at most 24 reports. Saving creates an immutable **historical evaluation receipt** at its recorded `as_of` time. An exception may expire between evaluation and saving; the receipt still describes that earlier evaluation and does not authorize a current action. Re-evaluate for a current result.

Receipt saves use `BEGIN IMMEDIATE`, an expected revision and UUID idempotency key. An identical persisted request is reconciled before checking the current revision, including after server restart or ticket loss. Reusing a UUID with different content fails. Concurrent different saves at one expected revision have exactly one winner. SQLite triggers prevent update/delete, and every read verifies the payload SHA-256. These hashes detect corruption under a trusted local-file boundary, not malicious administrator rewriting of both payload and hash.

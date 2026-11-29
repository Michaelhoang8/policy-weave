export type Scope = { audience: string; subjects: string[]; admin_ports: number[] };
export type Finding = {
  id: string;
  rule: string;
  resource: string;
  statement: number;
  field: string;
  message: string;
  disposition: string;
  resource_sha256: string;
  source_pointer: string;
  policy_pointer?: string;
};
export type Exception = {
  rule: string;
  resource: string;
  resource_sha256: string;
  context_sha256: string;
  reason: string;
  owner: string;
  expires_at: string;
  state?: string;
};
export type Resource = {
  address: string;
  type: string;
  actions: string[];
  after: Record<string, unknown> | string;
  source_pointer: string;
  display_json?: string;
};
export type Report = {
  schema: string;
  as_of: string;
  status: string;
  guardrail_pass: boolean;
  complete_for_profile: boolean;
  raw_sha256: string;
  context_sha256: string;
  counts: Record<string, number>;
  pack: { sha256: string };
  controls: Record<string, boolean>;
  scope: Scope;
  findings: Finding[];
  gaps: { resource: string; field: string; reason: string }[];
  exceptions: Exception[];
  ignored: { resource: string; reason: string }[];
  projection: Resource[];
  engine: { name: string; version: string; rego_sha256: string };
};
export type Evaluation = { ticket: string; sha256: string; report: Report };
export type Receipt = {
  display_json?: string;
  revision: number;
  created_at: string;
  sha256: string;
  payload: { note: string; review: Report };
};

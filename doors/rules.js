// The same six checks as internal/engine/guardrails.rego, written to run in a page or a terminal.
// Anything this reader does not fully understand is reported as "not checked", never as safe.

export const SCOPE = {
  audience: "sts.amazonaws.com",
  subjects: ["repo:example-org@10001/example-repo@20002:ref:refs/heads/main"],
  admin_ports: [22, 3389],
};
export const RULES = ["PW-IAM-001", "PW-OIDC-001", "PW-OIDC-002", "PW-IAM-002", "PW-CRED-001", "PW-NET-001"];

const list = (v) => (Array.isArray(v) ? v : typeof v === "string" ? [v] : []);
const isMap = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const GITHUB = "token.actions.githubusercontent.com";

/** Which doors are open? `facts` is what `read` returns, or the same shape the OPA rules take. */
export function check(facts) {
  const { scope } = facts,
    open = [];
  for (const r of facts.resources) {
    const add = (rule, statement = -1) => {
      if (!facts.controls || facts.controls[rule]) open.push({ rule, resource: r.address, statement });
    };
    r.trust.forEach((s, i) => {
      if (s.Effect !== "Allow") return;
      const who = s.Principal;
      if (who === "*" || (isMap(who) && Object.values(who).some((v) => list(v).includes("*")))) add("PW-IAM-001", i);
      const github =
        isMap(who) &&
        list(s.Action).includes("sts:AssumeRoleWithWebIdentity") &&
        list(who.Federated).some((v) => v.endsWith(`:oidc-provider/${GITHUB}`));
      if (!github) return;
      const exact = s.Condition?.StringEquals ?? {},
        audience = list(exact[`${GITHUB}:aud`]),
        subject = list(exact[`${GITHUB}:sub`]);
      if (!audience.length || audience.some((v) => v !== scope.audience)) add("PW-OIDC-001", i);
      if (!subject.length || subject.some((v) => !scope.subjects.includes(v))) add("PW-OIDC-002", i);
    });
    r.permissions.forEach((s, i) => {
      if (s.Effect === "Allow" && (list(s.Action).some((a) => /[*?]/.test(a)) || list(s.Resource).includes("*")))
        add("PW-IAM-002", i);
    });
    if (r.type === "aws_iam_access_key") add("PW-CRED-001");
    if (r.type === "aws_vpc_security_group_ingress_rule") {
      const n = r.network,
        world = n.cidr_ipv4 === "0.0.0.0/0" || n.cidr_ipv6 === "::/0",
        admin =
          n.ip_protocol === "-1" ||
          (["tcp", "6"].includes(n.ip_protocol) &&
            scope.admin_ports.some((port) => n.from_port <= port && port <= n.to_port));
      if (world && admin) add("PW-NET-001");
    }
  }
  return open;
}

/* ---------- reading a plan ---------- */
const CONDITIONS = new Set(["StringEquals", "StringLike", "ArnEquals", "ArnLike", "Bool", "IpAddress", "NotIpAddress"]);
const TRUST = new Set(["AssumeRole", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML", "TagSession", "SetSourceIdentity"].map((a) => "sts:" + a));
const PORTED = new Set(["tcp", "6", "udp", "17"]);
const PROTOCOLS = new Set([...PORTED, "icmp", "1", "icmpv6", "58", "-1"]);
const CHANGES = new Set(["create", "update", "no-op", "delete", "delete,create", "create,delete"]);

const marked = (m) => (typeof m === "boolean" ? m : m !== null && typeof m === "object" && Object.values(m).some(marked));
const hidden = (mask, field) => mask === true || (isMap(mask) && marked(mask[field] ?? false));
const words = (v) => {
  const l = typeof v === "string" ? [v] : v;
  if (!Array.isArray(l) || !l.length || !l.every((x) => typeof x === "string" && x)) throw new Error("A list of text values was expected.");
  return l;
};

function statements(text, trust) {
  if (typeof text !== "string") throw new Error("The policy isn’t stored as text.");
  const doc = JSON.parse(text);
  if (!isMap(doc) || doc.Version !== "2012-10-17" || Object.keys(doc).some((k) => !["Version", "Id", "Statement"].includes(k)))
    throw new Error("Only policies in the 2012-10-17 format are read.");
  const all = isMap(doc.Statement) ? [doc.Statement] : doc.Statement;
  if (!Array.isArray(all) || !all.length || all.length > 100) throw new Error("The policy has no statements that can be read.");
  const known = ["Sid", "Effect", "Action", "Condition", trust ? "Principal" : "Resource"];
  for (const s of all) {
    if (!isMap(s) || Object.keys(s).some((k) => !known.includes(k))) throw new Error("A statement uses fields such as NotAction, which aren’t read here.");
    if (!["Allow", "Deny"].includes(s.Effect)) throw new Error("A statement doesn’t say Allow or Deny.");
    const actions = words(s.Action);
    if (trust && actions.some((a) => !TRUST.has(a))) throw new Error("A trust action isn’t one of the five that are read here.");
    if (trust && s.Principal !== "*") {
      if (!isMap(s.Principal) || !Object.keys(s.Principal).length || Object.keys(s.Principal).some((k) => !["AWS", "Service", "Federated"].includes(k)))
        throw new Error("Who is trusted isn’t written in a form that is read here.");
      Object.values(s.Principal).forEach(words);
    }
    if (!trust) words(s.Resource);
    const condition = "Condition" in s ? s.Condition : {};
    if (!isMap(condition) || Object.keys(condition).some((k) => !CONDITIONS.has(k))) throw new Error("A condition isn’t one that is read here.");
    for (const clause of Object.values(condition)) {
      if (!isMap(clause) || !Object.keys(clause).length) throw new Error("A condition is empty.");
      Object.values(clause).forEach(words);
    }
  }
  return all;
}

/** An address range, tidied so that anything with a /0 is seen as the whole internet. */
function range(text, six) {
  if (typeof text !== "string") throw new Error("The address range can’t be read.");
  const [ip, bits, extra] = text.split("/"),
    n = /^\d{1,3}$/.test(bits ?? "") ? +bits : NaN;
  if (extra !== undefined || !(n <= (six ? 128 : 32))) throw new Error("The address range can’t be read.");
  const okay = six
    ? /^[0-9a-f:]+$/i.test(ip) && ip.includes(":") && (ip.match(/::/g) ?? []).length <= 1 && !ip.includes(":::") && ip.split(":").every((p) => p.length <= 4) && (ip.includes("::") ? ip.split(":").filter(Boolean).length <= 7 : ip.split(":").length === 8 && ip.split(":").every(Boolean))
    : /^(\d{1,3}\.){3}\d{1,3}$/.test(ip) && ip.split(".").every((p) => +p <= 255 && String(+p) === p);
  if (!okay) throw new Error("The address range can’t be read.");
  return n === 0 ? (six ? "::/0" : "0.0.0.0/0") : text;
}

/** Turn `terraform show -json` output into facts, plus everything that could not be checked. */
export function read(plan, scope = SCOPE) {
  if (!isMap(plan) || plan.format_version !== "1.2") throw new Error("This doesn’t look like a Terraform plan. Make one with: terraform show -json plan.out");
  if (plan.errored === true) throw new Error("Terraform says this plan failed, so there’s nothing to check.");
  if (!Array.isArray(plan.resource_changes) || !plan.resource_changes.length) throw new Error("This plan doesn’t change anything, so there’s nothing to check.");
  const resources = [],
    skipped = [];
  if (plan.complete === false) skipped.push({ resource: "plan", why: "Terraform says the plan isn’t complete." });
  for (const item of plan.resource_changes) {
    const { address, type, change } = item,
      skip = (why) => skipped.push({ resource: address, why });
    if (!isMap(change) || !CHANGES.has(String(change.actions))) {
      skip("The kind of change isn’t one that is read here.");
      continue;
    }
    if (String(change.actions) === "delete") continue; // nothing is left to check
    const policy = { aws_iam_role: "assume_role_policy", aws_iam_policy: "policy", aws_iam_role_policy: "policy", aws_iam_access_key: "user", aws_vpc_security_group_ingress_rule: "ip_protocol" }[type];
    if ((item.mode ?? "managed") !== "managed" || !policy) {
      skip(`${type} isn’t one of the five kinds checked here.`);
      continue;
    }
    if (item.provider_name !== "registry.terraform.io/hashicorp/aws") {
      skip("Only resources from the hashicorp/aws provider are checked.");
      continue;
    }
    const { after, after_unknown: unknown = false, after_sensitive: secret = false } = change;
    if (!isMap(after)) {
      skip("The plan doesn’t show how it will end up.");
      continue;
    }
    if (hidden(unknown, policy) || hidden(secret, policy) || after[policy] == null) {
      skip("Terraform won’t know, or won’t show, the part that matters until it runs.");
      continue;
    }
    const fact = { address, type, trust: [], permissions: [], network: {} };
    try {
      if (type === "aws_iam_role") {
        fact.trust = statements(after[policy], true);
        for (const extra of ["inline_policy", "managed_policy_arns", "permissions_boundary"]) {
          const v = after[extra],
            some = Array.isArray(v) || isMap(v) ? Object.keys(v).length : v;
          if (hidden(unknown, extra) || hidden(secret, extra) || some) skip(`Its ${extra.replaceAll("_", " ")} can’t be seen in the plan.`);
        }
      } else if (policy === "policy") fact.permissions = statements(after[policy], false);
      else if (type === "aws_vpc_security_group_ingress_rule") {
        const fields = ["cidr_ipv4", "cidr_ipv6", "ip_protocol", "from_port", "to_port", "prefix_list_id", "referenced_security_group_id"];
        if (fields.some((f) => hidden(unknown, f) || hidden(secret, f))) throw new Error("Part of the network rule is unknown or hidden.");
        const n = { ip_protocol: after.ip_protocol, from_port: after.from_port, to_port: after.to_port };
        if (!PROTOCOLS.has(n.ip_protocol)) throw new Error("The network protocol isn’t one that is read here.");
        if (after.cidr_ipv4 != null) n.cidr_ipv4 = range(after.cidr_ipv4, false);
        if (after.cidr_ipv6 != null) n.cidr_ipv6 = range(after.cidr_ipv6, true);
        if (("cidr_ipv4" in n) === ("cidr_ipv6" in n) || after.prefix_list_id || after.referenced_security_group_id)
          throw new Error("The rule points at a group or list instead of one address range.");
        const { from_port: lo, to_port: hi } = n;
        if (PORTED.has(n.ip_protocol) && !(Number.isInteger(lo) && Number.isInteger(hi) && 0 <= lo && lo <= hi && hi <= 65535))
          throw new Error("The ports aren’t a clear range.");
        fact.network = n;
      }
    } catch (error) {
      skip(error instanceof SyntaxError ? "The policy isn’t valid JSON." : error.message);
      continue;
    }
    resources.push(fact);
  }
  return { resources, skipped, scope };
}

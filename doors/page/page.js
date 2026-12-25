import { RULES, SCOPE, check, read } from "./rules.js";
import { DOORS } from "./words.js";
const $ = (id) => document.getElementById(id),
  esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]),
  many = (n, one) => `${n} ${one}${n === 1 ? "" : "s"}`,
  copy = (v) => JSON.parse(JSON.stringify(v)),
  GH = "token.actions.githubusercontent.com:",
  LOOK = [
    ["#ff8d78", "#7a1f3d", 330],
    ["#ffc24b", "#0b6b6b", 380],
    ["#7fcfc0", "#c2410c", 350],
    ["#c9b0f0", "#33378f", 400],
    ["#ffb3cb", "#155e3b", 340],
    ["#8fb8f2", "#8a1c1c", 370],
  ];
let plan = copy(START),
  own = false,
  facts,
  open,
  pick = "PW-IAM-002";
const find = (type) => plan.resource_changes.find((r) => r.type === type)?.change.after;

/* what the example says now, and the change that shuts each door */
const pin = (key, value) => {
  const role = find("aws_iam_role"),
    doc = JSON.parse(role.assume_role_policy),
    c = doc.Statement[0].Condition;
  if (c.StringLike) {
    delete c.StringLike[GH + key];
    if (!Object.keys(c.StringLike).length) delete c.StringLike;
  }
  (c.StringEquals ??= {})[GH + key] = value;
  role.assume_role_policy = JSON.stringify(doc);
};
const FIX = {
  "PW-OIDC-001": { was: `if the pass is made out to\n  anything like "*"`, now: `if the pass is made out to\n  exactly "${SCOPE.audience}"`, go: () => pin("aud", SCOPE.audience) },
  "PW-OIDC-002": { was: `if the pass comes from\n  anything like "repo:example-org@10001/*"`, now: `if the pass comes from\n  exactly "${SCOPE.subjects[0]}"`, go: () => pin("sub", SCOPE.subjects[0]) },
  "PW-IAM-002": {
    was: `Action    s3:*\nResource  *`,
    now: `Action    s3:GetObject, s3:PutObject\nResource  arn:aws:s3:::policy-weave-fixture/releases/*`,
    go: () => (find("aws_iam_policy").policy = JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: ["s3:GetObject", "s3:PutObject"], Resource: ["arn:aws:s3:::policy-weave-fixture/releases/*"] }] })),
  },
  "PW-CRED-001": { was: `resource "aws_iam_access_key" "legacy"`, now: `no key is made`, go: () => (plan.resource_changes = plan.resource_changes.filter((r) => r.type !== "aws_iam_access_key")) },
  "PW-NET-001": { was: `port 22 from 0.0.0.0/0\n(every address there is)`, now: `port 22 from 10.42.0.0/16\n(one private network)`, go: () => (find("aws_vpc_security_group_ingress_rule").cidr_ipv4 = "10.42.0.0/16") },
};

$("row").innerHTML = RULES.map((r, i) => {
  const [wall, door, tall] = LOOK[i];
  return `<button class="house" data-r="${r}" style="--wall:${wall};--door:${door};--tall:${tall}px;--say:#1c2548"><span class="pane"></span><span class="tagm">${DOORS[r].name}</span><span class="frame"><span class="door"></span></span><span class="glow"></span></button>`;
}).join("");
$("signs").innerHTML = RULES.map((r) => `<div class="sign" data-r="${r}">${DOORS[r].name}<small></small></div>`).join("");

function show() {
  facts = read(plan, scope());
  open = check(facts);
  const count = (r) => open.filter((o) => o.rule === r).length;
  for (const r of RULES) {
    const n = count(r),
      state = n ? (n > 1 ? `open, ${n} times` : "open") : "locked";
    const house = document.querySelector(`.house[data-r="${r}"]`),
      sign = document.querySelector(`.sign[data-r="${r}"]`);
    house.classList.toggle("open", n > 0);
    house.setAttribute("aria-label", `${DOORS[r].name}, ${state}`);
    house.setAttribute("aria-pressed", r === pick);
    sign.dataset.on = +(r === pick);
    sign.lastChild.textContent = state;
  }
  const doors = RULES.filter(count).length;
  $("intro").textContent = own
    ? doors
      ? `Your plan leaves ${many(doors, "door")} open.`
      : "Every door in your plan is locked. Check the list of what couldn’t be read before you relax."
    : doors
      ? `Every door is a way into a cloud account. ${doors === 5 ? "Five" : many(doors, "door")}${doors === 5 ? " of these" : ""} ${doors === 1 ? "is" : "are"} open in this example. Click ${doors === 1 ? "it" : "one"} to see who could walk in.`
      : "All six are locked. The release still works, and nobody else can get in.";
  panel(count(pick));
  $("found").innerHTML = own
    ? open.map((o) => `<li style="--c:var(--bad)"><b>${esc(o.resource)}</b>${DOORS[o.rule].problem} ${DOORS[o.rule].shut}</li>`).join("") +
      facts.skipped.map((s) => `<li style="--c:#66708f"><b>${esc(s.resource)}</b>Not checked. ${esc(s.why)}</li>`).join("")
    : "";
  $("back").hidden = !own;
}
function panel(n) {
  const d = DOORS[pick],
    fix = FIX[pick];
  const side = own
    ? n
      ? `<pre style="--c:var(--bad)"><b>Where</b>${open.filter((o) => o.rule === pick).map((o) => esc(o.resource)).join("\n")}</pre>`
      : ""
    : n
      ? `<pre style="--c:var(--bad)"><b>Now</b>${esc(fix.was)}</pre><pre style="--c:var(--good)"><b>Locked</b>${esc(fix.now)}</pre><button class="go" id="shut">Lock this door</button>`
      : fix
        ? `<pre style="--c:var(--good)"><b>Now</b>${esc(fix.now)}</pre>`
        : "";
  $("panel").innerHTML = `<div><h3>${n ? d.problem : `${d.name}: locked`}</h3><p>${n ? d.who : fix || own ? "Nothing in this plan leaves it open." : "This plan names who may come in, so it was never open."}</p><p><strong>How to lock it:</strong> ${d.shut}</p>${!own && plan.resource_changes.length && !n && open.length < 5 ? `<div class="btns"><button class="go plain" id="again">Unlock them all again</button></div>` : ""}</div><div>${side}</div>`;
  if ($("shut"))
    $("shut").onclick = () => {
      fix.go();
      show();
      document.querySelector(`.house[data-r="${pick}"]`).focus({ preventScroll: true });
    };
  if ($("again")) $("again").onclick = reset;
}
const scope = () =>
  own ? { audience: SCOPE.audience, subjects: $("subject").value.split(",").map((s) => s.trim()).filter(Boolean), admin_ports: $("ports").value.split(",").map(Number).filter((p) => p > 0 && p < 65536) } : SCOPE;
function reset() {
  plan = copy(START);
  own = false;
  $("msg").textContent = "";
  show();
}
$("row").onclick = (e) => {
  const h = e.target.closest(".house");
  if (h) ((pick = h.dataset.r), show());
};
$("subject").value = "repo:my-org/my-app:ref:refs/heads/main";
$("file").onchange = async (e) => {
  const f = e.target.files[0];
  if (!f) return;
  const old = [plan, own];
  try {
    plan = JSON.parse(await f.text());
    own = true;
    show();
    pick = open[0]?.rule ?? pick;
    show();
    $("msg").textContent = `${f.name}: ${open.length} open, ${facts.skipped.length} not checked.`;
  } catch (error) {
    [plan, own] = old;
    show();
    $("msg").textContent = error instanceof SyntaxError ? "That file isn’t JSON. Make one with: terraform show -json plan.out" : error.message;
  }
  e.target.value = "";
};
for (const id of ["subject", "ports"]) $(id).oninput = () => own && show();
$("back").onclick = reset;
$("copy").onclick = async () => {
  await navigator.clipboard.writeText($("yaml").textContent);
  $("copy").textContent = "Copied";
  setTimeout(() => ($("copy").textContent = "Copy"), 1600);
};
show();

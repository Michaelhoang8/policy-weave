#!/usr/bin/env node
// Check a Terraform plan from the terminal or a pipeline: node doors/check.js plan.json
// Exits 1 if anything is open and 2 if the file can't be read.
import { readFileSync } from "node:fs";
import { SCOPE, check, read } from "./rules.js";
import { DOORS } from "./words.js";

const args = process.argv.slice(2),
  value = (name) => (args.includes(name) ? args.splice(args.indexOf(name), 2)[1] : undefined),
  scope = { ...SCOPE },
  repo = value("--subject"),
  ports = value("--ports");
if (repo) scope.subjects = repo.split(",");
if (ports) scope.admin_ports = ports.split(",").map(Number);
if (args.length !== 1) {
  console.error("Usage: node doors/check.js plan.json [--subject repo:me/app:ref:refs/heads/main] [--ports 22,3389]");
  process.exit(2);
}
try {
  const facts = read(JSON.parse(readFileSync(args[0], "utf8")), scope),
    open = check(facts);
  for (const { rule, resource } of open) console.log(`OPEN  ${rule}  ${resource}\n      ${DOORS[rule].problem}`);
  for (const { resource, why } of facts.skipped) console.log(`?     ${resource}\n      ${why}`);
  console.log(`\n${open.length} open, ${facts.skipped.length} not checked, ${facts.resources.length} resources read.`);
  process.exitCode = open.length ? 1 : 0;
} catch (error) {
  console.error(error.message);
  process.exitCode = 2;
}

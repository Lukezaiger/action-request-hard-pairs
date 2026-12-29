"use strict";
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { spawnSync } = require("node:child_process");
const root = __dirname;
const read = file => fs.readFileSync(path.join(root, file), "utf8");
const html = read("index.html");
const begin = html.indexOf("    // BEGIN OFFLINE ENGINE");
const end = html.indexOf("    // END OFFLINE ENGINE", begin);
if (begin < 0 || end < 0) throw Error("Missing offline engine markers");
const engine = html.slice(begin, end);
const samples = ["edge_cases.json", "upgrade_dev_cases.json", "upgrade_challenge.json"].flatMap(file => JSON.parse(read(file)).map(row => row.text));
for (const file of ["pairs_v1.json", "holdout_v1.json", "regression_v2.json", "holdout_v2.json", "phase1_dev.json", "phase1_holdout.json", "phase1_round2_dev.json", "phase1_round2_holdout.json", "legacy_hardening_holdout.json"]) {
  for (const row of JSON.parse(read(file))) samples.push(row.scam, row.real);
}
const practice = html.match(/const PRACTICE_EXAMPLES = ([\s\S]*?);\s*const NO_MATCH_REMINDER/);
if (!practice) throw Error("Missing practice examples");
for (const row of JSON.parse(practice[1])) samples.push(row.message);

samples.push("Approve the authentication notification only if you initiated the login.", "When signing in yourself, approve the authentication screen.", "Your own bank may send a security PIN to your mobile.", "Buy gift vouchers for friends at the official store.");
samples.push("Ordinary text. ".repeat(1333), "send ".repeat(3999), "Your verification code is available. ".repeat(540));
const js = JSON.parse(vm.runInNewContext(
  engine + "\nJSON.stringify(samples.map(text => inspectMessage(text).map(rule => rule.name)))",
  { samples }, { timeout: 30000 }
));
const python = spawnSync("python3", ["-c",
  "import json,sys; from rules import inspect_message; " +
  "print(json.dumps([[n for n,_ in inspect_message(t)] for t in json.load(sys.stdin)]))"
], { cwd: root, input: JSON.stringify(samples), encoding: "utf8", maxBuffer: 8 * 1024 * 1024 });
if (python.status !== 0) throw Error(python.stderr || "Python failed");
const py = JSON.parse(python.stdout);
let failures = 0;
for (let i = 0; i < samples.length; i++) {
  if (JSON.stringify(js[i]) !== JSON.stringify(py[i])) {
    console.error("Parity mismatch", i, JSON.stringify({ js: js[i], py: py[i] }));
    failures++;
  }
}
if (failures) process.exitCode = 1;
else console.log("Python/JavaScript rule parity: " + samples.length + "/" + samples.length);

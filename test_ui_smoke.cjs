"use strict";
// Exercise the real inline script against a small DOM stub. This is not a browser test.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const html = fs.readFileSync(path.join(__dirname, "index.html"), "utf8");
const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)];
assert.equal(scripts.length, 1);
const script = scripts[0][1];
assert.doesNotMatch(script, /\b(?:fetch|XMLHttpRequest|WebSocket|sendBeacon|localStorage|sessionStorage|indexedDB)\b|document\.cookie/);
assert.doesNotMatch(html, /<script\b[^>]*\bsrc\s*=/i);
assert.doesNotMatch(html.slice(0, html.indexOf("<script>")), /id="(?:category-strip|scam-sample|real-sample)"/);
const samples = JSON.parse(html.match(/const PRACTICE_EXAMPLES = ([\s\S]*?);\s*const NO_MATCH_REMINDER/)[1]);
assert.equal(samples.length, 30);
const expected = new Map(samples.map((row, index) => [row.message, index % 2 === 0]));
assert.equal(expected.size, samples.length);

class Element {
  constructor() {
    this.value = "";
    this.textContent = "";
    this.className = "";
    this.hidden = true;
    this.children = [];
    this.events = {};
  }
  addEventListener(name, fn) { this.events[name] = fn; }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  focus() {}
  setAttribute(name, value) { this[name] = value; }
  async fire(name) {
    assert.equal(typeof this.events[name], "function", "Missing " + name + " handler");
    await this.events[name]();
  }
}

async function main() {
  const elements = new Map();
  const get = id => {
    if (!elements.has(id)) elements.set(id, new Element());
    return elements.get(id);
  };
  const windowEvents = {};
  const document = { getElementById: get, createElement: () => new Element() };
  const window = { addEventListener: (name, fn) => { windowEvents[name] = fn; } };
  const navigator = { clipboard: { readText: async () => "Send your verification code." } };
  vm.runInNewContext(script, { document, window, navigator }, { timeout: 3000 });

  await get("paste").fire("click");
  assert.equal(get("message").value, "Send your verification code.");
  await get("check").fire("click");
  assert.match(get("result").className, /warning/);
  assert.equal(get("result").hidden, false);
  await get("clear").fire("click");
  assert.equal(get("message").value, "");
  assert.equal(get("result").hidden, true);

  const seen = [];
  for (let index = 0; index < samples.length; index++) {
    await get("next-example").fire("click");
    const message = get("message").value;
    assert.ok(expected.has(message));
    assert.ok(!seen.includes(message), "No repeats within one rotation");
    seen.push(message);
    assert.equal(get("practice-status").textContent, `Sample ${index + 1} of ${samples.length}`);
    assert.equal(get("result").hidden, true);
    await get("check").fire("click");
    assert.match(get("result").className, expected.get(message) ? /warning/ : /safe/);
    assert.equal(get("result").hidden, false);
  }
  await get("next-example").fire("click");
  assert.equal(get("message").value, seen[0]);
  for (let index = samples.length - 1; index >= 0; index--) {
    await get("previous-example").fire("click");
    assert.equal(get("message").value, seen[index]);
    assert.equal(get("practice-status").textContent, `Sample ${index + 1} of ${samples.length}`);
    assert.equal(get("result").hidden, true);
  }
  await get("previous-example").fire("click");
  assert.equal(get("message").value, seen.at(-1));
  await get("clear").fire("click");
  assert.equal(get("message").value, "");
  assert.equal(get("result").hidden, true);
  await get("next-example").fire("click");
  assert.equal(get("message").value, seen[0]);
  await get("clear").fire("click");
  await get("check").fire("click");
  assert.equal(get("result").children[0].textContent, "Enter a message first");
  get("message").value = "A".repeat(20001);
  await get("check").fire("click");
  assert.equal(get("result").children[0].textContent, "Message too long");
  navigator.clipboard.readText = async () => { throw Error("Permission denied"); };
  await get("paste").fire("click");
  assert.equal(get("result").children[0].textContent, "Clipboard access unavailable");
  windowEvents.pagehide();
  assert.equal(get("message").value, "");
  console.log("UI stub smoke and static privacy checks passed");
}
main().catch(error => { console.error(error); process.exitCode = 1; });

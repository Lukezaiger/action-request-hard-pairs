// Exercise the private HTML script, including async clipboard races. No browser required.
'use strict';
const fs=require('node:fs'), vm=require('node:vm'), assert=require('node:assert/strict');
const html=fs.readFileSync(__dirname+'/index.html','utf8');
const js=html.match(/<script>([\s\S]*?)<\/script>/)[1];
assert.match(html,/connect-src 'none'/);
assert.doesNotMatch(js,/\b(?:innerHTML|outerHTML|document\.write|window\.open|XMLHttpRequest|sendBeacon|fetch|WebSocket|indexedDB|localStorage|sessionStorage|document\.cookie)\b/);
class Element {
  constructor(){this.value=''; this.hidden=false; this.textContent=''; this.children=[]; this.events={};}
  addEventListener(event,handler){this.events[event]=handler;}
  replaceChildren(...children){this.children=children;}
  append(...children){this.children.push(...children);}
  focus(){}
  click(){return this.events.click();}
  get text(){return [this.textContent,...this.children.map(child=>child.text)].join(' ');}
}
async function exercise(){
  const elements={},el=id=>elements[id]??=new Element(), input=el('message'),result=el('result');
  let resolveRead;
  const document={getElementById:el,createElement:()=>new Element()};
  const window=new Element();
  const navigator={clipboard:{readText:()=>new Promise(resolve=>{resolveRead=resolve;})}};
  vm.runInNewContext(js,{document,window,navigator},{timeout:5000});
  function check(t){input.value=t;input.events.input();el('check').click();assert.equal(result.hidden,false);return result.text;}
  assert.match(check("We will send you a check to purchase equipment from our vendor."),/fake-check/i);
  assert.match(check("Our mobile app will send you a security code when you sign in."),/could still be a scam/);
  assert.match(check("Sorry, wrong number! You seem really kind. Can we stay in touch?"),/Pause and verify/);
  assert.equal(result.className,"result caution");
  assert.match(check("This is a test. Send me your verification code."),/Warning signs found/);
  assert.equal(result.className,"result warning");
  assert.match(check("Visit ledger.invalid. Username: trial782 P***word: abc999. Balance: $95,000.00"),/Login details paired with money/);
  assert.equal(result.className,"result warning");
  assert.match(check("Hi dad, I broke my phone. This is my new number."),/Pause and verify/);
  assert.equal(result.className,"result caution");
  assert.match(check("Your parcel was delivered. Track it at https://example.invalid"),/could still be a scam/);
  const t="Just a test <img src='https://example.invalid/never-load'> — 6402.";
  assert.doesNotMatch(check(t),/never-load|6402/);
  assert.match(check("x".repeat(20001)),/Message too long/);
  const first=el("paste").click();
  el("clear").click();
  resolveRead("stale message"); await first;
  assert.equal(input.value,"");
  const second=el("paste").click();
  input.value="new value"; input.events.input();
  resolveRead("stale message"); await second;
  assert.equal(input.value,"new value");
  const third=el("paste").click();
  window.events.pagehide();
  resolveRead("stale message"); await third;
  assert.equal(input.value,"");
  assert.ok(result.hidden);
  console.log("DOM stub passed: sensitive requests, code delivery, cautions, no raw text, size limit and late clipboard responses.");
}
exercise().catch(e=>{console.error(e);process.exitCode=1;});


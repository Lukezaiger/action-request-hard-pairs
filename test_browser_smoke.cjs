"use strict";
// Optional real-browser test, for a machine with Playwright and Chromium.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const { chromium } = require("playwright");

async function main() {
  const options = { headless: true, args: ["--no-sandbox"] };
  if (process.env.CHROMIUM_PATH) options.executablePath = process.env.CHROMIUM_PATH;
  const browser = await chromium.launch(options);
  const cases = ["edge_cases.json", "upgrade_dev_cases.json"].flatMap(file =>
    JSON.parse(fs.readFileSync(path.join(__dirname, file), "utf8")));
  try {
    for (const [width, height] of [[320,568],[360,640],[390,844],[412,915],[1280,720]]) {
      const context = await browser.newContext({ offline: true, viewport:{width,height} });
      const page = await context.newPage();
      const errors = [], external = [];
      page.on("pageerror", error => errors.push(error.message));
      page.on("request", request => {
        if (/^https?:\/\//i.test(request.url())) external.push(request.url());
      });
      await page.goto(pathToFileURL(path.join(__dirname, "index.html")).href);
      await page.locator("#message").fill("Please send your verification code to our agent.");
      await page.locator("#check").click();
      const geometry = await page.evaluate(() => {
        const ids = ["message","check","paste","clear","previous-example","next-example","result"];
        const boxes = ids.map(id => {
          const { left, top, right, bottom } = document.getElementById(id).getBoundingClientRect();
          return { id, left, top, right, bottom };
        });
        return { boxes, scrollWidth:document.documentElement.scrollWidth,
          scrollHeight:document.documentElement.scrollHeight, viewportWidth:innerWidth,viewportHeight:innerHeight };
      });
      assert.ok(geometry.scrollWidth <= width && geometry.scrollHeight <= height, JSON.stringify(geometry));
      for (const box of geometry.boxes) {
        assert.ok(box.left >= 0 && box.top >= 0 && box.right <= width && box.bottom <= height, JSON.stringify(box));
      }
      assert.ok(await page.locator("#result .result-title").isVisible());
      if (width===360) {
        for (const test of cases) {
          await page.locator("#message").fill(test.text);
          await page.locator("#check").click();
          if (!test.text.trim()) {
            assert.equal(await page.locator("#result .result-title").textContent(), "Enter a message first", test.id);
          } else if (test.text.length > 20000) {
            assert.equal(await page.locator("#result .result-title").textContent(), "Message too long", test.id);
          } else {
            assert.match(await page.locator("#result").getAttribute("class"), test.alert ? /warning|caution/ : /safe/, test.id);
          }
        }
      }
      assert.equal(await page.locator("#category-strip").count(),0);
      await page.locator("#next-example").click();
      const first = await page.locator("#message").inputValue();
      await page.locator("#next-example").click();
      assert.notEqual(await page.locator("#message").inputValue(), first);
      await page.locator("#previous-example").click();
      assert.equal(await page.locator("#message").inputValue(), first);
      await page.locator("#check").click();
      assert.match(await page.locator("#result").getAttribute("class"),/warning|safe/);
      await page.locator("#clear").click();
      assert.equal(await page.locator("#message").inputValue(),"");
      assert.equal(await page.locator("#result").isVisible(),false);
      assert.equal(await page.locator("#result-idle").isVisible(),true);
      await page.locator("#message").fill("Never share your verification code.");
      await page.locator("#check").click();
      assert.match(await page.locator("#result").getAttribute("class"),/safe/);
      assert.deepEqual(errors,[]);
      assert.deepEqual(external,[]);
      console.log("Viewport "+width+"x"+height+": controls, visible result, practice, clearing, offline behavior passed");
      await context.close();
    }
    console.log("Chromium offline UI: "+cases.length+" authored cases and five viewport layouts passed");
  } finally { await browser.close(); }
}
main().catch(error => { console.error(error); process.exitCode = 1; });

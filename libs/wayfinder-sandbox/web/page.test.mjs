// The sim pages' static markup, checked for what an audit would fail them on
// without a browser. Heading order (wf-vpi1): a screen-reader user moving
// through a page by headings reads each one as a section of the heading above
// it, so a level may go up any number of steps but down only one at a time.
//
// Run: node --test libs/wayfinder-sandbox/web/*.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const PAGES = ["../../../www/sim/index.html", "../../../www/sim/sandbox/index.html"];

/** The heading levels of `html`, in document order, with each one's text. */
function headings(html) {
  return [...html.matchAll(/<h([1-6])\b[^>]*>([\s\S]*?)<\/h\1>/g)].map((m) => ({
    level: Number(m[1]),
    text: m[2].replace(/<[^>]*>/g, "").replace(/\s+/g, " ").trim(),
  }));
}

test("headings() reads levels in document order including a skipped one", () => {
  const hs = headings('<h1 class="a">One</h1><p>x</p><h3>Th<b>ree</b></h3>');
  assert.deepEqual(hs, [
    { level: 1, text: "One" },
    { level: 3, text: "Three" },
  ]);
});

for (const rel of PAGES) {
  test(`${rel.replace(/^(\.\.\/)+/, "")} never skips a heading level going down`, () => {
    const html = readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");
    const hs = headings(html);
    assert.equal(hs[0]?.level, 1, "the page opens with its h1");
    for (let i = 1; i < hs.length; i++)
      assert.ok(
        hs[i].level <= hs[i - 1].level + 1,
        `h${hs[i].level} "${hs[i].text}" follows h${hs[i - 1].level} "${hs[i - 1].text}"`,
      );
  });
}

// AI-generated (Claude, Anthropic), 2026-12-16. Requires human security review before production use. See CREDITS.md.
// The UI's design rules as tests: measured colour contrast (WCAG 2.x), accessibility hooks, the things the design
// deliberately does not use, and the policy diff view.
import test from "node:test";
import assert from "node:assert/strict";
import { page } from "../dist/ui.js";
import { renderPolicyBody, policyToc } from "../dist/panel-policy.js";

const html = page({ title: "Deneme", subtitle: "Yönetici", body: "<p>x</p>" });
const css = /<style>([\s\S]*?)<\/style>/.exec(html)[1];

function tokens(theme) {
  const m = new RegExp(`:root\\[data-theme="${theme}"\\]\\{([^}]*)\\}`).exec(css);
  assert.ok(m, `${theme} tokens`);
  return Object.fromEntries([...m[1].matchAll(/--([\w-]+):(#[0-9a-f]{6})/gi)].map((x) => [x[1], x[2]]));
}
const lum = (hex) => {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const ratio = (a, b) => { const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x); return (hi + 0.05) / (lo + 0.05); };

for (const theme of ["dark", "light"]) {
  test(`contrast (${theme}): text, accent, status and diff colours meet WCAG AA; control borders meet 3:1`, () => {
    const t = tokens(theme);
    const text = [["fg", "bg"], ["fg", "sheet"], ["fg", "sheet2"], ["muted", "bg"], ["muted", "sheet"], ["muted", "sheet2"],
      ["accent", "bg"], ["accent", "sheet"], ["accent-fg", "accent"], ["ok", "bg"], ["ok", "sheet"], ["err", "bg"], ["err", "sheet"],
      ["warn", "bg"], ["warn", "sheet"], ["fg", "add"], ["fg", "del"], ["fg", "chg"], ["ok", "add"], ["err", "add"], ["err", "del"], ["ok", "del"]];
    for (const [a, b] of text) assert.ok(ratio(t[a], t[b]) >= 4.5, `${theme}: ${a} on ${b} = ${ratio(t[a], t[b]).toFixed(2)}`);
    for (const surface of ["bg", "sheet"]) assert.ok(ratio(t.ctl, t[surface]) >= 3, `${theme}: control border on ${surface} = ${ratio(t.ctl, t[surface]).toFixed(2)}`);
  });
}

test("design rules: no gradients, shadows or text shadows; one radius token; reduced motion respected", () => {
  assert.doesNotMatch(css, /gradient|box-shadow|text-shadow|backdrop-filter/);
  assert.doesNotMatch(css, /text-transform\s*:\s*uppercase/);
  assert.match(css, /--r:6px/);
  assert.match(css, /prefers-reduced-motion:no-preference/);
  assert.match(css, /:focus-visible\{outline:2px solid var\(--accent\)/);
  assert.doesNotMatch(css, /animation\s*:|@keyframes/);
});

test("accessibility hooks: skip link, main landmark, labelled theme buttons, language", () => {
  assert.match(html, /<html lang="tr"/);
  assert.match(html, /<a class="skip" href="#main">/);
  assert.match(html, /<main id="main">/);
  assert.match(html, /id="b-dark"[^>]*data-theme-set="dark"[^>]*aria-label="Koyu tema"/);
  assert.match(html, /id="b-light"[^>]*data-theme-set="light"[^>]*aria-label="Açık tema"/);
  assert.match(html, /role="group" aria-label="Tema"/);
  assert.match(css, /:root\[data-theme="light"\]/);
  assert.doesNotMatch(html, /class="top"[^>]*style=/);
});

const view = (o = {}) => ({ enabled: true, path: "/etc/hardtools/config.json", exists: true, version: "0123456789abcdef", text: "{}", locked: false,
  runningProfile: "custom", fileProfile: "custom", restartNeeded: false, lint: [], ...o });

test("policy page: no inline styles, escaped values, status shown as text (not colour alone)", () => {
  const out = renderPolicyBody({ view: view({ restartNeeded: true, locked: true, lint: [{ id: "x", level: "warn", message: "<b>x</b>" }] }) });
  assert.doesNotMatch(out, /style="/);
  assert.match(out, /<b>Yeniden başlatma gerekli\.<\/b>/);
  assert.match(out, /<b>Kilitli \(custom\.lock\)\.<\/b>/);
  assert.match(out, /<span class="tag loosen">Uyarı<\/span>/);
  assert.match(out, /&lt;b&gt;x&lt;\/b&gt;/);
  assert.match(out, /<label for="policy-text">JSON<\/label>/);
});

test("policy toc lists only sections that exist on the page", () => {
  assert.deepEqual(policyToc({ view: view() }).map((t) => t.id), ["durum", "politika"]);
  assert.deepEqual(policyToc({ view: view({ lint: [{ id: "a", level: "info", message: "m" }] }), preview: { ok: true, errors: [], changes: [], loosens: [], newWarnings: [], text: "{}" } }).map((t) => t.id),
    ["durum", "bulgular", "politika", "onizleme"]);
  assert.deepEqual(policyToc({ view: view({ enabled: false }) }), []);
});

test("diff view: '−' old line, '+' new line, text alternatives for screen readers, loosening tagged", () => {
  const preview = {
    ok: true, errors: [], text: "{}", newWarnings: [],
    changes: [
      { path: "shell.timeoutMs", from: 60000, to: 5000 },
      { path: "fs.secretScan", from: undefined, to: "off" },
      { path: "fs.denyWrite", from: [".git", "x"], to: undefined },
    ],
    loosens: ['fs.secretScan: block → off', 'fs.denyWrite: ".git" kaldırıldı'],
  };
  const out = renderPolicyBody({ view: view(), preview });
  const rows = [...out.matchAll(/<div class="diff-row (add|del)">([\s\S]*?)<\/div><\/div>/g)].map((m) => ({ kind: m[1], body: m[2] }));
  assert.deepEqual(rows.map((r) => r.kind), ["del", "add", "add", "del"]);
  assert.match(rows[0].body, /−<\/span>.*kaldırıldı: .*<code>shell\.timeoutMs<\/code> = <code>60000<\/code>/s);
  assert.match(rows[1].body, /eklendi: .*<code>5000<\/code>/s);
  assert.doesNotMatch(rows[0].body + rows[1].body, /gevşetir/, "tightening is not tagged");
  assert.match(rows[2].body, /<code>fs\.secretScan<\/code> = <code>&quot;off&quot;<\/code><span class="tag loosen">gevşetir<\/span>/);
  assert.match(rows[3].body, /<code>fs\.denyWrite<\/code>.*<span class="tag loosen">gevşetir<\/span>/s);
  assert.match(out, /<b>Politikayı gevşetiyor:<\/b>/);
  assert.match(out, /role="group" aria-label="Değişiklikler"/);
});

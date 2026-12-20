// AI-generated (Claude, Anthropic), 2026-12-20. Requires human review before production use. See CREDITS.md.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parsePublicOrigin, discover, render, listingValues, LISTING_ENV } from "../scripts/render-chatgpt-plugin.mjs";

const tplDir = new URL("../chatgpt-plugin/", import.meta.url);
const read = name => readFileSync(new URL(name, tplDir), "utf8");

const env = {
  HARDTOOLS_CHATGPT_DEVELOPER: "Örnek Ltd.",
  HARDTOOLS_CHATGPT_CATEGORY: "Developer Tools",
  HARDTOOLS_CHATGPT_SUPPORT_URL: "https://ornek.com/destek",
  HARDTOOLS_CHATGPT_PRIVACY_URL: "https://ornek.com/gizlilik",
  HARDTOOLS_CHATGPT_TERMS_URL: "https://ornek.com/kosullar",
  HARDTOOLS_CHATGPT_DEMO_URL: "https://ornek.com/demo",
};

test("chatgpt plugin: public origin must be a permanent https root", () => {
  assert.equal(parsePublicOrigin("https://mcp.ornek.com"), "https://mcp.ornek.com");
  assert.equal(parsePublicOrigin("https://mcp.ornek.com/"), "https://mcp.ornek.com");
  for (const bad of ["http://mcp.ornek.com", "https://x.trycloudflare.com", "https://mcp.ornek.com/mcp", "https://mcp.ornek.com/?a=1", "", "no-url"]) {
    assert.throws(() => parsePublicOrigin(bad), /HARDTOOLS_PUBLIC_URL|Geçici/, bad);
  }
});

test("chatgpt plugin: endpoints come from live discovery and must share the origin", async () => {
  const origin = "https://mcp.ornek.com";
  const ok = async () => ({ ok: true, json: async () => ({
    authorization_endpoint: `${origin}/authorize`, token_endpoint: `${origin}/token` }) });
  assert.deepEqual(await discover(origin, ok), {
    PUBLIC_MCP_URL: `${origin}/mcp`, AUTHORIZATION_URL: `${origin}/authorize`, TOKEN_URL: `${origin}/token`,
  });
  const foreign = async () => ({ ok: true, json: async () => ({
    authorization_endpoint: "https://evil.example/authorize", token_endpoint: `${origin}/token` }) });
  await assert.rejects(discover(origin, foreign), /authorization_endpoint/);
  const down = async () => ({ ok: false, status: 503, json: async () => ({}) });
  await assert.rejects(discover(origin, down), /HTTP 503/);
});

test("chatgpt plugin: temporary tunnel host is accepted only with HARDTOOLS_ALLOW_TUNNEL=1", () => {
  const url = "https://abc-def.trycloudflare.com";
  const prev = process.env.HARDTOOLS_ALLOW_TUNNEL;
  try {
    delete process.env.HARDTOOLS_ALLOW_TUNNEL;
    assert.throws(() => parsePublicOrigin(url), /Geçici tünel/);
    process.env.HARDTOOLS_ALLOW_TUNNEL = "1";
    assert.equal(parsePublicOrigin(url), url);
  } finally {
    if (prev === undefined) delete process.env.HARDTOOLS_ALLOW_TUNNEL; else process.env.HARDTOOLS_ALLOW_TUNNEL = prev;
  }
});

test("chatgpt plugin: missing listing fields fail instead of leaving placeholders", () => {
  assert.throws(() => listingValues({}), /HARDTOOLS_CHATGPT_DEVELOPER/);
  assert.throws(() => listingValues({ ...env, HARDTOOLS_CHATGPT_PRIVACY_URL: "http://ornek.com" }), /https/);
  const values = listingValues(env);
  assert.deepEqual(Object.keys(values).sort(), Object.keys(LISTING_ENV).sort());
});

test("chatgpt plugin: rendered package is complete valid JSON with no placeholders", async () => {
  const origin = "https://mcp.ornek.com";
  const endpoints = await discover(origin, async () => ({ ok: true, json: async () => ({
    authorization_endpoint: `${origin}/authorize`, token_endpoint: `${origin}/token` }) }));
  const values = { ...listingValues(env), ...endpoints, VERSION: "1.5.45",
    WEBSITE_URL: "https://github.com/tickwarden/hardtools", CLIENT_MODE: "dcr" };
  const plugin = JSON.parse(render(read("plugin.json.tpl"), values));
  const mcp = JSON.parse(render(read("mcp.json.tpl"), values));
  assert.equal(plugin.version, "1.5.45");
  assert.equal(plugin.developer_name, "Örnek Ltd.");
  assert.equal(plugin.test_cases.positive.length, 5);
  assert.equal(plugin.test_cases.negative.length, 3);
  const server = mcp.mcpServers.hardtools;
  assert.equal(server.url, `${origin}/mcp`);
  assert.equal(server.extensions["com.openai"].auth.authorizationUrl, `${origin}/authorize`);
  assert.equal(server.extensions["com.openai"].auth.client.mode, "dcr");
  assert.ok(!/\{\{|YER_TUTUCU/.test(JSON.stringify(plugin) + JSON.stringify(mcp)), "yer tutucu kalmamalı");
});

test("chatgpt plugin: a value with quotes is escaped, not allowed to break the JSON", () => {
  const out = render('{"a": "{{X}}"}', { X: 'tırnak " ve \\ ters eğik' });
  assert.deepEqual(JSON.parse(out), { a: 'tırnak " ve \\ ters eğik' });
  assert.throws(() => render('{"a": "{{Y}}"}', {}), /Y/);
});

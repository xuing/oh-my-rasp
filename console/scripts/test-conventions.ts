/** Unit tests for the console convention lint rules and i18n coverage helpers. */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Linter } from "eslint";
import conventionsPlugin from "../eslint-rules/conventions.js";
import { checkMessages, collectUsedKeys } from "./i18n-coverage.ts";

function lint(code: string, rule: string) {
  const linter = new Linter();
  return linter.verify(code, {
    files: ["**/*.tsx"],
    languageOptions: {
      ecmaVersion: 2023,
      sourceType: "module",
      parserOptions: { ecmaFeatures: { jsx: true } },
      globals: { window: "readonly" }
    },
    plugins: { ohmyrasp: conventionsPlugin },
    rules: { [`ohmyrasp/${rule}`]: "error" }
  }, "fixture.tsx");
}

function expectReject(rule: string, code: string) {
  const errors = lint(code, rule);
  assert.notEqual(errors.length, 0, `expected rejection: ${code}`);
}

function expectAccept(rule: string, code: string) {
  const errors = lint(code, rule).filter((m) => m.fatal || m.ruleId);
  assert.deepEqual(errors.map((m) => m.message), [], `expected acceptance: ${code}`);
}

// ohmyrasp/no-hardcoded-colors: rejects fixed colors and unsafe signal contrast.
for (const code of [
  'const x = <div className="text-[#ff0000]" />;',
  'const x = <div style={{ color: "rgba(0,0,0,0.5)" }} />;',
  'const x = <div className="text-rose-400" />;',
  'const x = <div className="bg-zinc-900" />;',
  'const x = <div className="text-white" />;',
  'const x = <div className="bg-signal text-obsidian" />;',
  'const x = <path fill="#fff" />;'
]) expectReject("no-hardcoded-colors", code);

// It accepts semantic tokens, tinted signal fill with dark text, and SVG non-paint values.
for (const code of [
  'const x = <div className="text-critical" />;',
  'const x = <div className="bg-panel" />;',
  'const x = <div className="bg-signal text-on-signal" />;',
  'const x = <div className="bg-signal/10 text-obsidian" />;',
  'const x = <path fill="var(--color-signal)" />;',
  'const x = <path fill="none" />;',
  'const x = <path fill="url(#grad)" />;'
]) expectAccept("no-hardcoded-colors", code);

// ohmyrasp/no-untranslated-jsx: rejects raw user-facing English and dialog copy.
for (const code of [
  'const x = <span>Loading module…</span>;',
  'const x = <select aria-label="Select application" />;',
  'const x = <button title="Delete item" />;',
  'const x = <input placeholder="Enter application name" />;',
  'window.confirm("Delete?");'
]) expectReject("no-untranslated-jsx", code);

// It accepts translated copy and tight brand/technical allowlist entries.
for (const code of [
  'const x = <span>{t("Loading module…")}</span>;',
  'const x = <span>OhMyRasp</span>;',
  'const x = <span>KEV</span>;',
  'const x = <select aria-label={t("Select application")} />;',
  'const x = <input placeholder="https://hooks.example" />;',
  'const x = <input placeholder="app-node-01" />;',
  'window.confirm(t("Delete?"));'
]) expectAccept("no-untranslated-jsx", code);

// i18n coverage: placeholder sets must agree across English (the key), zh, and ja.
assert.equal(checkMessages({
  zh: { "Block {count} items": "{count} 件をブロック" },
  ja: { "Block {count} items": "{count} 件拦截" }
}, new Set()).length, 0);
assert.notEqual(checkMessages({
  zh: { "Block {count} items": "{total} 件をブロック" },
  ja: { "Block {count} items": "{count} 件拦截" }
}, new Set()).length, 0);
assert.notEqual(checkMessages({
  zh: { Empty: "" },
  ja: { Empty: "empty" }
}, new Set()).length, 0);

// Both quote styles are collected from source files.
const root = mkdtempSync(join(tmpdir(), "ohmyrasp-i18n-test-"));
try {
  mkdirSync(join(root, "routes"));
  writeFileSync(join(root, "routes", "x.tsx"), 'const a = t("Double \\"quoted\\""); const b = t(\'Single quoted\');\n');
  const keys = collectUsedKeys(root);
  assert.equal(keys.has('Double "quoted"'), true);
  assert.equal(keys.has("Single quoted"), true);
} finally {
  rmSync(root, { recursive: true, force: true });
}

console.log("console convention tests passed");

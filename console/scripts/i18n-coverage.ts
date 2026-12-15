/**
 * i18n coverage check (run: `npm run i18n:check`).
 *
 * Enforces the i18n spec:
 *   1. zh and ja tables have identical key sets (parity).
 *   2. Every directly-quoted `t("…")` or `t('…')` key in the source exists in both tables.
 *   3. `{placeholder}` interpolation parity across English (the key), zh, and ja.
 *   4. zh and ja translations are non-empty.
 *
 * Node 26 strips TypeScript types natively, so this runs without a build step.
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, resolve } from "node:path";
import { messages } from "../src/i18n/messages.ts";

export type Messages = Record<string, Record<string, string>>;

export function walk(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...walk(full));
    else if (/\.tsx?$/.test(name) && !name.endsWith("messages.ts")) out.push(full);
  }
  return out;
}

function unescapeKey(key: string): string {
  return key.replace(/\\(["'])/g, "$1");
}

// Extract keys from directly quoted t("…") and t('…') calls (handles escaped quotes).
export function collectUsedKeys(srcDir: string): Set<string> {
  const usedKeys = new Set<string>();
  const callRe = /\bt\(\s*(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)')/g;
  for (const file of walk(srcDir)) {
    const text = readFileSync(file, "utf8");
    let m: RegExpExecArray | null;
    while ((m = callRe.exec(text))) usedKeys.add(unescapeKey(m[1] ?? m[2]));
  }
  return usedKeys;
}

export function placeholders(text: string): string[] {
  return [...text.matchAll(/\{([A-Za-z_$][\w$]*)\}/g)].map((m) => m[1]).sort();
}

export function checkMessages(tables: Messages, usedKeys: Set<string>): string[] {
  const zh = new Set(Object.keys(tables.zh));
  const ja = new Set(Object.keys(tables.ja));
  const problems: string[] = [];

  for (const k of zh) if (!ja.has(k)) problems.push(`ja missing key present in zh: "${k}"`);
  for (const k of ja) if (!zh.has(k)) problems.push(`zh missing key present in ja: "${k}"`);

  for (const k of usedKeys) {
    if (!zh.has(k)) problems.push(`zh missing translation for used key: "${k}"`);
    if (!ja.has(k)) problems.push(`ja missing translation for used key: "${k}"`);
  }

  for (const k of zh) {
    const english = placeholders(k).join(",");
    const zhText = tables.zh[k];
    const jaText = tables.ja[k];
    if (zhText.trim() === "") problems.push(`zh empty translation for key: "${k}"`);
    if (jaText?.trim() === "") problems.push(`ja empty translation for key: "${k}"`);
    if (zhText !== undefined && placeholders(zhText).join(",") !== english) {
      problems.push(`zh placeholders differ for "${k}": en {${english}} vs zh {${placeholders(zhText).join(",")}}`);
    }
    if (jaText !== undefined && placeholders(jaText).join(",") !== english) {
      problems.push(`ja placeholders differ for "${k}": en {${english}} vs ja {${placeholders(jaText).join(",")}}`);
    }
  }
  return problems;
}

export function run(): number {
  const here = dirname(fileURLToPath(import.meta.url));
  const srcDir = join(here, "..", "src");
  const usedKeys = collectUsedKeys(srcDir);
  const problems = checkMessages(messages, usedKeys);
  if (problems.length > 0) {
    console.error(`i18n coverage FAILED (${problems.length} issue(s)):`);
    for (const p of problems) console.error("  - " + p);
    return 1;
  }
  console.log(`i18n coverage OK — ${usedKeys.size} used keys, zh=${Object.keys(messages.zh).length}, ja=${Object.keys(messages.ja).length}.`);
  return 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exit(run());
}

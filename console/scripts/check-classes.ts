import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { __unstable__loadDesignSystem } from "@tailwindcss/node";
import { Scanner } from "@tailwindcss/oxide";

/**
 * Fails on a color utility that names no theme token, such as `bg-accent-subtle` when the token is `accent-soft`.
 * Tailwind drops such a class without a warning, so the element silently loses its color. Candidates come from
 * Tailwind's own scanner and are compiled by the design system built from src/styles.css, exactly as the build does.
 */
const colorRoots = new Set([
  "bg",
  "text",
  "border",
  "border-t",
  "border-b",
  "border-l",
  "border-r",
  "border-x",
  "border-y",
  "ring",
  "ring-offset",
  "outline",
  "fill",
  "stroke",
  "divide",
  "accent",
  "caret",
  "decoration",
  "placeholder",
  "from",
  "via",
  "to",
  "shadow",
]);

const src = resolve(import.meta.dirname, "../src");
const design = await __unstable__loadDesignSystem(readFileSync(resolve(src, "styles.css"), "utf8"), { base: src });
const candidates = new Scanner({ sources: [{ base: src, pattern: "**/*.{ts,tsx}", negated: false }] })
  .scan()
  .filter((candidate) =>
    design.parseCandidate(candidate).some((parsed) => parsed.kind === "functional" && parsed.value !== null && colorRoots.has(parsed.root)),
  );
const compiled = design.candidatesToCss(candidates);
const unknown = candidates.filter((_, index) => compiled[index] === null).sort();

if (unknown.length > 0) {
  console.error(`Color utilities with no theme token (see the --color-* tokens in src/styles.css):\n  ${unknown.join("\n  ")}`);
  process.exit(1);
}

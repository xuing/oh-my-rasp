import js from "@eslint/js";
import { defineConfig } from "eslint/config";
import jsxA11y from "eslint-plugin-jsx-a11y-x";
import reactHooks from "eslint-plugin-react-hooks";
import globals from "globals";
import tseslint from "typescript-eslint";

export default defineConfig(
  { ignores: ["dist/**", "node_modules/**", "test-results/**", "playwright-report/**", "src/api/gen/**", "src/routeTree.gen.ts"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["src/**/*.{ts,tsx}"],
    languageOptions: { globals: globals.browser },
    plugins: { "react-hooks": reactHooks },
    rules: {
      "react-hooks/rules-of-hooks": "error",
      "react-hooks/exhaustive-deps": "error",
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],
      "@typescript-eslint/consistent-type-imports": ["error", { fixStyle: "inline-type-imports" }],
      "no-restricted-imports": [
        "error",
        {
          paths: [
            { name: "sonner", message: "Import toast from @/ui/toaster, which owns the toaster's look." },
            {
              name: "radix-ui",
              importNames: ["Dialog"],
              message: "Use Modal from @/ui/modal: every modal surface shares one focus and aria-modal contract.",
            },
            {
              name: "@tanstack/react-query",
              importNames: ["useMutation"],
              message: "Use useAction from @/api/use-action: it guards double submits and makes the caller say where a refusal shows.",
            },
          ],
        },
      ],
    },
  },
  {
    files: ["src/ui/toaster.tsx", "src/api/use-action.ts", "src/ui/modal.tsx"],
    rules: { "no-restricted-imports": "off" },
  },
  {
    ...jsxA11y.configs.recommended,
    files: ["src/**/*.tsx"],
    rules: {
      ...jsxA11y.configs.recommended.rules,
      "jsx-a11y-x/label-has-associated-control": ["error", { depth: 3 }],
      "no-restricted-syntax": [
        "error",
        {
          selector: "JSXText[value=/\\p{L}{2,}/u]",
          message: "Visible text comes from the i18n catalog (src/i18n/en.ts), so every locale shows it.",
        },
        {
          selector: "JSXAttribute[name.name=/^(aria-label|title|placeholder|alt)$/] > Literal[value=/\\p{L}{2,}/u]",
          message: "Accessible names come from the i18n catalog (src/i18n/en.ts).",
        },
      ],
    },
  },
  {
    files: ["public/**/*.js"],
    languageOptions: { globals: globals.browser, sourceType: "script" },
  },
  {
    files: ["scripts/**/*.ts", "e2e/**/*.ts", "*.{js,ts}"],
    languageOptions: { globals: globals.node },
  },
  {
    files: ["e2e/**/*.spec.ts"],
    rules: {
      "no-restricted-syntax": [
        "error",
        ...[
          "CallExpression[callee.property.name='press'][arguments.0.value='Escape']",
          "CallExpression[callee.property.name='click'][callee.object.callee.property.name='getByRole'] Property[key.name='name'] > MemberExpression[object.property.name='common'][property.name=/^(cancel|close|discard)$/]",
        ].map((selector) => ({
          selector,
          message:
            "Use close(surface, by) from ./fixtures: it waits until the surface is gone. closeUnsaved gives the question that an unsaved edit asks, and startClosing is for a test of the fading itself.",
        })),
      ],
    },
  },
  {
    // Playwright reads a fixture's dependencies from its parameter pattern; one with none is written `({}, use)`.
    files: ["e2e/**/*.ts"],
    rules: { "no-empty-pattern": "off" },
  },
);

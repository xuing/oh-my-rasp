import { existsSync } from "node:fs";
import { registerHooks } from "node:module";
import { fileURLToPath } from "node:url";

/**
 * Lets `node --test` load source the way Vite does: `@/` is `src/`, and extensionless imports find their `.ts` file
 * or folder `index.ts`. Without it, a test of any module that imports a value through the alias fails to load.
 */
const src = new URL("../src/", import.meta.url);
const sourceFile = (url: URL) => [".ts", "/index.ts"].map((suffix) => new URL(url.href + suffix)).find((candidate) => existsSync(fileURLToPath(candidate)));

registerHooks({
  resolve(specifier, context, nextResolve) {
    const aliased = specifier.startsWith("@/") ? new URL(specifier.slice(2), src) : undefined;
    const relative = /^\.\.?\//.test(specifier) && context.parentURL ? new URL(specifier, context.parentURL) : undefined;
    const target = aliased ?? relative;
    if (target && !/\.[cm]?[jt]sx?$/.test(target.pathname)) {
      const file = sourceFile(target);
      if (file) return nextResolve(file.href, context);
    }
    return nextResolve(aliased?.href ?? specifier, context);
  },
});

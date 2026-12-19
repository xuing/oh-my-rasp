# OhMyRASP Console

The web console of the OhMyRASP control plane. [docs/console.md](../docs/console.md) describes its screens, stack, container and layout; [CONVENTIONS.md](CONVENTIONS.md) says how code here is written.

## Quick Start

Requires the Node.js range in `engines.node` of `package.json`.

```bash
npm ci
npm run dev          # http://127.0.0.1:5273, proxies /api to VITE_API_TARGET (default http://127.0.0.1:18090)
```

## Check

```bash
npm test             # generated code, Prettier, ESLint, theme classes, typecheck, unit tests
npm run build        # production build into dist/
npm run gen          # regenerate the API client and route tree after changing the spec or routes
```

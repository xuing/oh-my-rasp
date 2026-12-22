# Console

**Languages:** English | [简体中文](console.zh-CN.md)

The `console/` directory holds the OhMyRASP control-plane web console: a single-page React application served same-origin with the Go control-plane API. It reaches the API only through a client generated from [api/api/openapi.yaml](../api/api/openapi.yaml), so the console and the server share one contract.

## Technology Stack

Versions are pinned in `console/package.json` and `api/Dockerfile`:

| Layer | Package |
|---|---|
| Runtime requirement | Node.js (range in `engines.node`; Node Alpine image tag in `api/Dockerfile`) |
| UI framework | `react`, `react-dom` |
| Type checking | `typescript` and `@typescript/native` (aliases defined in `package.json`) |
| Build tool | `vite` (`@vitejs/plugin-react`) |
| Routing | `@tanstack/react-router`, file routes under `src/routes/` |
| Data fetching | `@tanstack/react-query` |
| API client | `@hey-api/openapi-ts`: typed SDK, query helpers and zod response schemas in `src/api/gen/` |
| Forms and validation | `react-hook-form`, `zod` |
| Components | Radix primitives, `cmdk`, `sonner`, `lucide-react` |
| Styling | `tailwindcss`, `@tailwindcss/vite` (theme tokens in `src/styles.css`) |
| Tests | `node --test` unit tests; `@playwright/test` live suite |

## Navigation, Scoping, and Access

- **Application pages** live under `/apps/<application id>/`. The top bar switches the application and, on pages that support it, narrows to one environment. `/` opens the application you used last.
- **Pages for all applications** (Policies, Alerts, Applications) and **administration pages** (Users, Audit log, System) sit beside them. The sidebar and the command menu (Ctrl+K or ⌘K) list only the pages your capabilities allow. Opening one you cannot use reads as not found, the same answer the API gives.
- **The URL holds the view**: filters, tabs and the open detail sheet are search parameters, so a reload or a shared link shows the same thing.
- **Errors** are worded from the `code` the API returns, in the reader's language, and field errors appear on their inputs. When someone else changed the same thing first (HTTP 409 on `expected_revision`), the screen says so and loads the latest state.
- **Languages and theme**: English, 简体中文 and 日本語; light, dark or the system setting. Both are in the user menu and the command menu.

## Screens

| Screen | Path | Description |
|---|---|---|
| Overview | `/apps/<id>/overview` | Attacks on the application and the health of its instances, for the whole application or one environment. |
| Threats | `/apps/<id>/threats` | Security events, newest first, with facet filters, including the address they came from. A sheet says what happened, which rule or setting decided it and under which policy, and leads to the attacks from the same address. Case export; delete, restore and purge through the recycle bin. |
| Instances | `/apps/<id>/instances` | Hosts running the agent, with their status, whether they block or only report, their version and the policy they run; alias, ignore and delete; how to connect a new instance. |
| Protection | `/apps/<id>/protection` | The policy the application or one environment runs, with assign, canary rollout, unassign and restore from history, each previewed as the number of instances it changes. Hardening, allowlist, hook and decision-model settings, showing what each inherits. |
| Software | `/apps/<id>/software` | Dependencies the instances load, with vulnerability and known-exploited summaries and CSV export. Baseline findings by check, each opening to its remediation and the hosts it concerns. |
| Observability | `/apps/<id>/observability` | Hook latency, per-instance overhead and policy-version performance from agent telemetry. |
| Settings | `/apps/<id>/settings` | Name and description, environments, the application secret, deletion. |
| Policies | `/policies`, `/policies/<id>` | Policies, where each version runs and how to move a place to another version. A draft editor changes one rule or many, tests a rule against a recorded event and says why it matched or not, and shows what a version changes before it is saved. |
| Alerts | `/alerts` | Webhook rules for all applications or one, with conditions and a test send; the delivery log, which names the event each delivery was about. |
| Applications | `/applications` | The applications you can see, and creating one. |
| Users | `/admin/users` | Accounts, roles and application access; password reset, disable and delete. Needs `users:read`. |
| Audit log | `/admin/audit` | Who changed what, in words, filterable by person, action and object, and exportable as CSV. Needs `audit_logs:read`. |
| System | `/admin/system` | Public API address, minimum agent version, the running version, and deleting old data after a preview. Needs `system:manage`. |
| Sign in | `/login` | Email and password, with language and theme. |

Paths of the previous console (`/threats`, `/instances`, `/software`, `/protection`, `/observability`, `/access`) redirect once to their new place, for the application you used last.

## Local Development

Run from `console/` (Node.js range in `engines.node` of `console/package.json`):

```bash
npm ci
npm run dev
```

`npm run dev` serves `http://127.0.0.1:5273` and proxies `/api` to `VITE_API_TARGET` (default `http://127.0.0.1:18090`). It listens on loopback only; set `VITE_HOST=0.0.0.0` to expose it on purpose. To target another API:

```bash
VITE_API_TARGET=http://127.0.0.1:18090 npm run dev
```

After changing `api/api/openapi.yaml` or adding a route file, regenerate the client and the route tree:

```bash
npm run gen
```

## Verification

```bash
npm test            # generated code up to date, Prettier, ESLint and the theme-class check, typecheck, unit tests
npm run build       # typecheck and production build into dist/
npm run test:live   # Playwright against a running stack (see below)
```

`npm run test:live` drives the console of a running stack with Chromium (run `npx playwright install chromium` once). It targets `http://127.0.0.1:18090`, or `OHMYRASP_E2E_LIVE_URL`, and opens a stack on this machine at `0.0.0.0`: there the browser withholds what it offers only over https and on localhost, as it does at the `http://<host>:18090` most people use. It signs in as `OHMYRASP_E2E_ADMIN_EMAIL` / `OHMYRASP_E2E_ADMIN_PASSWORD`, falling back to the bootstrap admin from the environment or the root `.env`. Before the tests it seeds one application, whose names carry a run tag, through the generated client. Every object the run creates, through that client or in the browser, is recorded by id as the create answers (`e2e/owned.ts`), and teardown deletes exactly those, dependents first; the seeded events go to the recycle bin and are purged. Only an answer confirms a removal (success, or 404 for something already gone); whatever is not confirmed stays recorded, fails the run, and is retried by the next run's setup. The record, the stored session and the seed live under `e2e/.state/<host>/`, one directory per stack, and a lock there keeps a second run against the same stack from starting. The inventory the seeded instance reports has no removal by id and stays with its deleted application until a maintenance cleanup. The `mobile` project runs `mobile.spec.ts` on a 390×844 touch screen, and `accessibility.spec.ts` scans every page with axe in the light and dark themes. A console error, an uncaught page error or a 5xx answer in any tab fails the test, unless the test routed that 5xx itself and declared it (`expectServerError`), and so does a response that breaks the contract, because the console logs one as an error. A routed answer is checked against the operation's generated schema before it is served (`contract`). CI runs the suite in the `compose-smoke` job of [control.yml](../.github/workflows/control.yml).

Contributor rules that a check cannot see are in [console/CONVENTIONS.md](../console/CONVENTIONS.md).

## Serving the Console

The API serves the console, so one address is both and the browser calls its own origin. `api/Dockerfile` builds `dist/` with a Node Alpine image and copies it into the API image, which names the folder in `OHMYRASP_CONSOLE_DIR`. An API without that variable serves no console. What it answers ([console.go](../api/internal/httpapi/console.go)):

- Any `GET` outside `/api/` and `/v1/` that no operation serves gets the file at that path, or `index.html`, whose router knows the console's pages.
- Files under `/assets/` are named by their content and sent with `Cache-Control: public, max-age=31536000, immutable`. A missing one is a `404` that no cache keeps.
- Every other file is sent with `Cache-Control: no-cache` and an `ETag`, so browsers pick up a new release on the next load.
- Every file carries the security headers, among them a `Content-Security-Policy` that allows only the console's own scripts.

## Source Layout

```text
console/
  src/
    api/         generated client (gen/), error wording, query invalidation, the caller's capabilities
    features/    one folder per screen: its components and pure modules with their unit tests
    routes/      file routes: search schemas, capability guards, the page each path renders
    shell/       sidebar, top bar, application switcher, command menu, user menu
    ui/          primitives with no API knowledge: table, sheet, dialog, field, charts
    i18n/        catalogs (en is the source; zh and ja must match its type) and formatters
    lib/         session, storage, theme, form helpers, time ranges
    styles.css   Tailwind theme tokens for light and dark
  scripts/       route generation, generated-code check, theme-class check, unit-test resolver
```

## Related Documentation

- [Console Conventions](../console/CONVENTIONS.md): how data, forms, text and styling are done in `console/`
- [Architecture](architecture.md): how the console connects to the Go API and storage layer
- [API Reference](api-reference.md): REST endpoints consumed by the console
- [Getting Started](getting-started.md): starting the full stack locally

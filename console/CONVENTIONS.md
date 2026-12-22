# Console conventions

How things are done in `console/`. `npm test` enforces what it can (generated code, formatting, lint, theme classes, types, unit tests); this file holds the rest.

## Data

- The API client in `src/api/gen/` is generated from `api/api/openapi.yaml` by `npm run gen`. Never edit it. Components use its `…Options` and `…Mutation` helpers with TanStack Query and never call `fetch`; downloads go through the SDK with `parseAs: "text"` so the session token is sent.
- A write needs no invalidation code: after a mutation succeeds, or is refused because what it acted on changed or is gone (`conflict`, `not_found`), the mutation cache (`src/api/write-invalidation.ts`) cancels reads in flight and marks every cached read stale, so what is on screen refetches. Any other failure (a refused input, a network error) changed nothing, so nothing refetches. A write that cannot change anything cached (an export, a test send) passes `meta: { invalidates: false }`.
- Show errors from their `code`, never the server's prose: `errorMessage(error, t, overrides)` for a sentence. A form declares `errorPlaces`, the JSON pointer of each request member it shows mapped to its form field (`"/rules/#/when/#/field": "rules.#.when.#.base"`), and `applyFieldErrors(form, error, t, errorPlaces)` puts each field error beside that control; anything unplaced goes to the form's own error line. Pass `overrides` for codes an action expects, such as `conflict`.
- A write that carries `expected_revision` or `expected_secret_version` and loses the race gets 409 with that field. `isStale(error)` recognises it; the screen says what happened and refetches.
- Filters, tabs and the open sheet live in the URL: each route declares a zod `validateSearch` schema whose fields `.catch(undefined)`, so a hand-edited link degrades to defaults instead of an error.

## Forms

- `react-hook-form` with `zodResolver`. Schemas take the catalog for their messages and mirror the server's limits (`nameSchema`, `textSchema`, `passwordSchema`).
- A form that edits what the server holds uses `useEditForm` (`src/lib/form.ts`). When the server changes, fields the operator has not edited take the new value and edited ones keep the edit. Send only `changed`, the fields edited against the snapshot the draft is based on, so two people editing different fields do not overwrite each other, and call `saved()` in the write's `onSuccess`. react-hook-form's `dirtyFields` misses a removed list item, so nothing reads it.
- A form with unsaved changes uses `useDiscardGuard`: it asks before Cancel, in-app navigation and reload. So does a secret the server returns once, from the write that produces it until the operator closes it, with wording that says the secret is lost (`secret-panel.tsx`).
- A form whose save closes or reloads it is disabled while the save is out, competing actions included, so its answer never takes an edit made meanwhile with it. `DialogContent` does this for its body when `busy`; a sheet or page form puts its controls in a `fieldset` disabled by the pending write. A form that reconciles through `useEditForm`'s `saved()` keeps a later edit and stays editable.
- Buttons that write use `useAction`, which ignores a second click while the first request runs.

## Layout

- `src/features/<screen>/` holds a screen's components and its pure modules. Logic that branches goes in a `.ts` module with a `.test.ts` beside it (`settings-model.ts`, `cleanup.ts`), so it is tested without rendering.
- Route files in `src/routes/` only wire the search schema, guards and the page. Each page names the operation it is for in the page lists of `src/shell/nav.ts`. `beforeLoad` checks it with `requirePage(queryClient, path)`, so a page the caller cannot use reads as not found and the link to it is hidden by the same entry. A link into an application goes to `firstAppPage(may)`.
- A control asks `useMe().may("deleteEvents")` about the operation it calls, and a panel asks about the operation it reads before it mounts, so its queries never start. What an operation requires is `x-capability` in the contract, generated into `src/api/gen/capabilities.gen.ts`; no capability is written by hand.
- `src/ui/` primitives know nothing about the API. `src/shell/` is the frame around every page.

## Tests

- The live suite deletes what it created by the ids the ownership ledger recorded; a test does not clean up after itself, and nothing is found or deleted by name.
- A test that writes to an object other tests read (the seeded policy, application or environment) creates its own instead.
- A routed answer goes through `contract(<generated response schema>, value)`, so a fixture the API could never send fails where it is written; a routed 5xx is declared with `expectServerError`, so every other 5xx still fails the test.
- A held or delayed request is matched by what it carries (its rules, its body), never by how many came before it: the page may send checks of its own first.

## Text

- Every visible string and accessible name comes from the catalogs in `src/i18n/`: `en.ts` is the source, and `zh.ts` and `ja.ts` are typed against it, so a missing key fails typecheck. ESLint rejects literal text in JSX.
- Pass formatted values into a message (`t.protection.until(fmt.dateTime(at))`) rather than joining pieces, so each language orders its own sentence.
- Numbers, dates, durations and sizes go through `fmt` from `useI18n()`.

## Style

- Colors come from the theme tokens in `src/styles.css`. `npm run lint` fails on a color class that names no token, which Tailwind would otherwise drop without a word.
- Toasts come from `@/ui/toaster`; ESLint rejects importing `sonner` directly.

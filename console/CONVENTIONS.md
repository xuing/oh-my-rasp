# Console conventions

How things are done in `console/`. `npm test` enforces what it can (generated code, formatting, lint, theme classes, types, unit tests); this file holds the rest.

## Data

- The API client in `src/api/gen/` is generated from `api/api/openapi.yaml` by `npm run gen`. Never edit it. Components use its `…Options` and `…Mutation` helpers with TanStack Query and never call `fetch`; downloads go through the SDK with `parseAs: "text"` so the session token is sent.
- After a write, invalidate by operation name with `invalidateOperations(queryClient, operations)`. Keep each feature's list next to it (`alertQueries`, `userQueries`); the `Operation` type makes a misspelled name a type error.
- Show errors from their `code`, never the server's prose: `errorMessage(error, t, overrides)` for a sentence, `applyFieldErrors(form, error, t)` to put field errors on their inputs. Pass `overrides` for codes an action expects, such as `conflict`.
- A write that carries `expected_revision` or `expected_secret_version` and loses the race gets 409 with that field. `isStale(error)` recognises it; the screen says what happened and refetches.
- Filters, tabs and the open sheet live in the URL: each route declares a zod `validateSearch` schema whose fields `.catch(undefined)`, so a hand-edited link degrades to defaults instead of an error.

## Forms

- `react-hook-form` with `zodResolver`. Schemas take the catalog for their messages and mirror the server's limits (`nameSchema`, `textSchema`, `passwordSchema`).
- Send only what changed (`formState.dirtyFields`), so two people editing different fields do not overwrite each other.
- A form with unsaved changes uses `useDiscardGuard`: it asks before Cancel, in-app navigation and reload.
- Buttons that write use `useAction`, which ignores a second click while the first request runs.

## Layout

- `src/features/<screen>/` holds a screen's components and its pure modules. Logic that branches goes in a `.ts` module with a `.test.ts` beside it (`settings-model.ts`, `cleanup.ts`), so it is tested without rendering.
- Route files in `src/routes/` only wire the search schema, guards and the page. A page that needs a capability checks it in `beforeLoad` with `requireCapability`, so a page the caller cannot use reads as not found.
- `src/ui/` primitives know nothing about the API. `src/shell/` is the frame around every page.

## Text

- Every visible string and accessible name comes from the catalogs in `src/i18n/`: `en.ts` is the source, and `zh.ts` and `ja.ts` are typed against it, so a missing key fails typecheck. ESLint rejects literal text in JSX.
- Pass formatted values into a message (`t.protection.until(fmt.dateTime(at))`) rather than joining pieces, so each language orders its own sentence.
- Numbers, dates, durations and sizes go through `fmt` from `useI18n()`.

## Style

- Colors come from the theme tokens in `src/styles.css`. `npm run lint` fails on a color class that names no token, which Tailwind would otherwise drop without a word.
- Toasts come from `@/ui/toaster`; ESLint rejects importing `sonner` directly.

# Contributing to OhMyRASP

Run the checks your change triggers from the repository root. They are the commands CI runs:

```bash
python3 scripts/gates.py changed          # which checks, and why
python3 scripts/gates.py run --changed    # run them; add --slow for a change to the Java agent
```

`python3 scripts/gates.py list` names every check with its paths and commands. `Makefile` has wider test targets, from `make test-fast` to `make test-full`. [docs/getting-started.md](docs/getting-started.md) sets up a running stack.

## Go control-plane API

The tests need PostgreSQL and Valkey, and a test whose service is missing fails instead of being skipped. [`scripts/with-test-services.sh`](scripts/with-test-services.sh) starts both on free ports, runs a command against them and removes them:

```bash
python3 scripts/gates.py run api                          # everything, in the Go image the API is built with
scripts/with-test-services.sh go -C api test ./...        # with your own Go
(cd api && go generate ./...)                             # after a change to api/api/openapi.yaml
```

## React console

```bash
cd console
npm ci
npm run gen         # after a change to api/api/openapi.yaml
npm test            # generated code, Prettier, ESLint and theme classes, typecheck, unit tests
npm run build       # production build into dist/
```

What each check covers, and the live suite against a running stack: [docs/console.md](docs/console.md#verification). How code there is written: [console/CONVENTIONS.md](console/CONVENTIONS.md).

## Java agent

[java-agent/AGENTS.md](java-agent/AGENTS.md) has the rules that are easy to break and the command that checks the agent on one JDK.

## Pull request expectations

- Keep each PR focused on one logical change.
- Run `python3 scripts/gates.py run --changed` (and `--slow` for Java agent changes).
- Commit regenerated outputs when inputs change (`python3 scripts/check-docs.py` checks freshness).
- Keep paired `.zh-CN.md` docs synchronized with English edits.

## License

By contributing to OhMyRASP you agree that your contribution will be licensed under the [Apache License 2.0](LICENSE).

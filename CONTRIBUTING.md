# Contributing to OhMyRASP

Run triggered CI gates from the repository root:

```bash
python3 scripts/gates.py changed
python3 scripts/gates.py run --changed
```

See `Makefile` for multi-tier test targets (`make test-fast`, `make test-changed`, `make test-standard`, `make test-smoke`, `make test-full`) and [docs/getting-started.md](docs/getting-started.md) for environment setup.

## Pull request expectations

- Keep each PR focused on one logical change.
- Run `python3 scripts/gates.py run --changed` (and `--slow` for Java agent changes).
- Commit regenerated outputs when inputs change (`python3 scripts/check-docs.py` checks freshness).
- Keep paired `.zh-CN.md` docs synchronized with English edits.

## License

By contributing to OhMyRASP you agree that your contribution will be licensed under the [Apache License 2.0](LICENSE).

.PHONY: test-fast test-changed test-standard test-smoke test-full vulhub-audit

# Tier 1: Ultra-fast parallel local dev loop (< 1 min)
test-fast:
	python3 scripts/test-suite.py fast

# Tier 1 (incremental): Run only subsystems touched since main
test-changed:
	python3 scripts/test-suite.py fast --changed

# Tier 2: Pre-merge standard regression (~2-5 min, includes Playwright E2E + deploy + rule-cases)
test-standard:
	python3 scripts/test-suite.py standard

# Tier 2 + 5 representative real-container Vulhub targets (cached under OHMYRASP_CACHE_DIR)
test-smoke:
	python3 scripts/test-suite.py standard --with-vulhub-smoke

# Tier 3: Full heavy acceptance (10+ min, sharded in CI via .github/workflows/vulhub-nightly.yml)
test-full:
	python3 scripts/test-suite.py full

# Audit Vulhub Java coverage ledger against external Vulhub checkout
vulhub-audit:
	python3 java-agent/scripts/check-vulhub-java-coverage.py --vulhub-root "$${OHMYRASP_VULHUB_ROOT:?set OHMYRASP_VULHUB_ROOT to a Vulhub checkout}"

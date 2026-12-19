import { test } from "node:test";
import assert from "node:assert/strict";
import { formatBytes, formatDuration, formatRelative } from "./format.ts";

test("durations pick a unit by magnitude with three significant figures", () => {
  assert.equal(formatDuration("en", 1.3333334), "1.33 µs");
  assert.equal(formatDuration("en", 9_999), "10 ms");
  assert.equal(formatDuration("en", 12_345), "12.3 ms");
  assert.equal(formatDuration("en", 1_375_000), "1.38 s");
});

test("bytes use binary steps", () => {
  assert.equal(formatBytes("en", 512), "512 B");
  assert.equal(formatBytes("en", 33_379_669), "31.8 MB");
});

test("relative time is localised and says 'now' for the last ten seconds", () => {
  const now = new Date("2026-12-19T00:00:00Z");
  assert.equal(formatRelative("en", new Date("2026-12-18T23:59:55Z"), now), "now");
  assert.equal(formatRelative("en", new Date("2026-12-18T23:57:00Z"), now), "3 minutes ago");
  assert.equal(formatRelative("ja", new Date("2026-12-18T21:00:00Z"), now), "3 時間前");
  assert.equal(formatRelative("zh", new Date("2026-12-17T00:00:00Z"), now), "前天");
});

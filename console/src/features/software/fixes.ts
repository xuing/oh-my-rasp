import type { DependencyVulnerability } from "@/api/gen/types.gen";

const byVersion = new Intl.Collator("en", { numeric: true });

/** The highest version named as a fix, and how many vulnerabilities name none; undefined when none does. */
export function highestFix(vulnerabilities: readonly Pick<DependencyVulnerability, "fixed_version">[]): { version: string; unfixed: number } | undefined {
  const versions = vulnerabilities.flatMap((vulnerability) => (vulnerability.fixed_version ? [vulnerability.fixed_version] : []));
  const version = versions.toSorted((a, b) => byVersion.compare(a, b)).at(-1);
  return version === undefined ? undefined : { version, unfixed: vulnerabilities.length - versions.length };
}

import type { FieldError, Rule, RuleInput } from "@/api/gen/types.gen";

export const ruleActions = ["log", "block", "ignore"] as const;
export const ruleSeverities = ["critical", "high", "medium", "low", "info"] as const;
export const maxPredicates = 16;
export const maxRules = 500;

/**
 * Declarative predicate fields the agents understand. `request.header.` and `request.param.` take a name after the
 * dot, so the editor offers them as prefixes with a name input.
 */
export const predicateFields = [
  "arg",
  "stack",
  "request.uri",
  "request.method",
  "request.query",
  "request.header.",
  "request.param.",
  "request.correlated",
] as const;
export const predicateOps = ["contains", "not_contains", "==", "!=", "starts_with", "ends_with", "matches"] as const;

/** A rule in the editor. `key` gives new rules (no id yet) a stable identity in lists; it never reaches the server. */
export type DraftRule = { key: string; rule: RuleInput };

const isDeclarative = (rule: RuleInput | Rule) => rule.type === "declarative" || (rule.when?.length ?? 0) > 0;

/**
 * The canonical form of a rule: blank optional members dropped and the type spelled out, so a rule read back from
 * the server and the same rule after an edit that changed nothing compare equal.
 */
export function normalizeRule(rule: RuleInput | Rule): RuleInput {
  const out: RuleInput = {
    name: rule.name.trim(),
    hook: rule.hook.trim(),
    expression: rule.expression.trim(),
    type: isDeclarative(rule) ? "declarative" : "builtin",
  };
  if (rule.id) out.id = rule.id;
  const algorithm = rule.algorithm?.trim();
  if (algorithm) out.algorithm = algorithm;
  const action = ruleActions.find((candidate) => candidate === rule.action);
  if (action) out.action = action;
  if (rule.severity) out.severity = rule.severity;
  const description = rule.description?.trim();
  if (description) out.description = description;
  const tags = rule.tags?.map((tag) => tag.trim()).filter(Boolean);
  if (tags?.length) out.tags = tags;
  if (rule.when?.length) out.when = rule.when.map(({ field, op, value }) => ({ field: field.trim(), op, value }));
  if (rule.outside_request !== undefined) out.outside_request = rule.outside_request;
  return out;
}

/** normalizeRule builds its members in a fixed order, so equal rules serialize to equal text. */
const fingerprint = (rule: RuleInput | Rule) => JSON.stringify(normalizeRule(rule));

export function toDraft(rules: readonly Rule[]): DraftRule[] {
  return rules.map((rule, index) => ({ key: rule.id || `rule-${index}`, rule: normalizeRule(rule) }));
}

export function fromDraft(draft: readonly DraftRule[]): RuleInput[] {
  return draft.map((entry) => normalizeRule(entry.rule));
}

export type RuleDiff = { added: number; removed: number; changed: number; reordered: boolean };

/** What saving the draft changes against the version it started from. Rules are matched by id; a rule without one is new. */
export function diffRules(base: readonly Rule[], draft: readonly RuleInput[]): RuleDiff {
  const before = new Map(base.map((rule) => [rule.id, fingerprint(rule)]));
  const kept: string[] = [];
  let added = 0;
  let changed = 0;
  for (const rule of draft) {
    const previous = rule.id === undefined ? undefined : before.get(rule.id);
    if (rule.id === undefined || previous === undefined || kept.includes(rule.id)) {
      added += 1;
      continue;
    }
    kept.push(rule.id);
    if (previous !== fingerprint(rule)) changed += 1;
  }
  const survivors = base.filter((rule) => kept.includes(rule.id)).map((rule) => rule.id);
  return { added, removed: base.length - survivors.length, changed, reordered: survivors.some((id, index) => kept[index] !== id) };
}

export const hasChanges = (diff: RuleDiff) => diff.added + diff.removed + diff.changed > 0 || diff.reordered;

/** A server problem pointing into the submitted rules: the rule's index, and the pointer inside that rule ("" for the rule itself). */
export type RuleProblem = { index: number; pointer: string; problem: FieldError };

const intoRule = /^\/rules\/(\d+)(\/.*)?$/;

/**
 * A validation's problems, split into those inside one rule and those about the rules as a whole (an encoded size, a
 * count). A verdict of invalid with nothing to point at still counts as one whole-set problem, so it cannot read as valid.
 */
export function splitProblems({ valid, problems }: { valid: boolean; problems: readonly FieldError[] }): { byRule: RuleProblem[]; overall: FieldError[] } {
  const byRule: RuleProblem[] = [];
  const overall: FieldError[] = [];
  for (const problem of problems) {
    const match = intoRule.exec(problem.path);
    if (match) byRule.push({ index: Number(match[1]), pointer: match[2] ?? "", problem });
    else overall.push(problem);
  }
  if (!valid && problems.length === 0) overall.push({ path: "/rules", code: "invalid", message: "" });
  return { byRule, overall };
}

/** A predicate field as the editor shows it: the field, or a header/param prefix with the name after it. */
export function splitPredicateField(field: string): { base: (typeof predicateFields)[number] | "other"; name: string } {
  for (const prefix of ["request.header.", "request.param."] as const) {
    if (field.startsWith(prefix)) return { base: prefix, name: field.slice(prefix.length) };
  }
  const known = predicateFields.find((candidate) => candidate === field);
  return known ? { base: known, name: "" } : { base: "other", name: field };
}

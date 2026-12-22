import { z } from "zod";
import type { FieldError, Rule, RuleInput } from "@/api/gen/types.gen";
import { zRuleInput, zRulePredicate } from "@/api/gen/zod.gen";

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
 * A rule's representation, not its text: empty optional members dropped, the type spelled out and members in one
 * order, so a rule read back from the server and the same rule after an edit that changed nothing compare equal. What
 * was written is kept as written; the server refuses what a rule may not hold, and rewrites nothing either.
 */
export function normalizeRule(rule: RuleInput | Rule): RuleInput {
  const out: RuleInput = {
    name: rule.name,
    hook: rule.hook,
    type: isDeclarative(rule) ? "declarative" : "builtin",
  };
  if (rule.id) out.id = rule.id;
  if (rule.algorithm) out.algorithm = rule.algorithm;
  if (rule.expression) out.expression = rule.expression;
  const action = ruleActions.find((candidate) => candidate === rule.action);
  if (action) out.action = action;
  if (rule.severity) out.severity = rule.severity;
  if (rule.description) out.description = rule.description;
  if (rule.tags?.length) out.tags = [...rule.tags];
  if (rule.when?.length) out.when = rule.when.map(({ field, op, value }) => ({ field, op, value }));
  if (rule.outside_request !== undefined) out.outside_request = rule.outside_request;
  // The wrapper's URI is what a rule reads when it says nothing.
  if (rule.uriSource === "container") out.uriSource = rule.uriSource;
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

/**
 * The rules as the editor reads them: the transport schema, closed. A member the editor would drop (a typo such as
 * `actoin`) is refused rather than lost, and a built-in rule with conditions is refused rather than read as
 * declarative, so the text never means something other than what Save sends.
 */
const editorRule = z
  .strictObject({ ...zRuleInput.shape, when: z.array(z.strictObject(zRulePredicate.shape)).max(maxPredicates).optional() })
  .refine((rule) => !(rule.type === "builtin" && rule.when?.length), { path: ["when"], params: { contradiction: true } });
const ruleList = z.array(editorRule).min(1).max(maxRules);

export const formatRules = (rules: readonly RuleInput[]) => JSON.stringify(rules, null, 2);

/**
 * What JSON text says: the rules it holds, or why it holds none. A shape problem names where it is (a JSON pointer
 * into the list) and what: members the editor does not know, a built-in rule with conditions, or any other value
 * that is not a rule's.
 */
export type ParsedRules =
  | { rules: RuleInput[] }
  | { error: "syntax" }
  | { error: "count" }
  | { error: "unknown"; pointer: string; keys: string[] }
  | { error: "contradiction" | "invalid"; pointer: string };

export function parseRules(text: string): ParsedRules {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return { error: "syntax" };
  }
  const result = ruleList.safeParse(value);
  if (result.success) return { rules: result.data.map(normalizeRule) };
  const [issue] = result.error.issues;
  if (!issue || issue.path.length === 0) return { error: "count" };
  const pointer = `/${issue.path.join("/")}`;
  if (issue.code === "unrecognized_keys") return { error: "unknown", pointer, keys: issue.keys };
  if (issue.code === "custom" && issue.params?.contradiction) return { error: "contradiction", pointer };
  return { error: "invalid", pointer };
}

/** One difference between two sets of rules. */
export type RuleChange = { kind: "added" | "removed"; rule: RuleInput } | { kind: "changed"; from: RuleInput; to: RuleInput };
export type RuleDiff = { changes: RuleChange[]; reordered: boolean };

/** What `rules` changes against `base`, in the order the rules are read. Rules are matched by id; a rule without one is new. */
export function diffRules(base: readonly Rule[], rules: readonly (RuleInput | Rule)[]): RuleDiff {
  const before = new Map(base.map((rule) => [rule.id, rule]));
  const kept = new Set<string>();
  const changes: RuleChange[] = [];
  for (const rule of rules) {
    const previous = rule.id === undefined ? undefined : before.get(rule.id);
    if (rule.id === undefined || previous === undefined || kept.has(rule.id)) {
      changes.push({ kind: "added", rule: normalizeRule(rule) });
      continue;
    }
    kept.add(rule.id);
    if (fingerprint(previous) !== fingerprint(rule)) changes.push({ kind: "changed", from: normalizeRule(previous), to: normalizeRule(rule) });
  }
  for (const rule of base) if (!kept.has(rule.id)) changes.push({ kind: "removed", rule: normalizeRule(rule) });
  const survivors = base.filter((rule) => kept.has(rule.id));
  const order = [...kept];
  return { changes, reordered: survivors.some((rule, index) => order[index] !== rule.id) };
}

export const hasChanges = (diff: RuleDiff) => diff.changes.length > 0 || diff.reordered;

/** The members two versions of one rule differ in, in the order the editor shows them. */
export function changedMembers(from: RuleInput, to: RuleInput): Exclude<keyof RuleInput, "id">[] {
  return ruleMembers.filter((member) => JSON.stringify(from[member]) !== JSON.stringify(to[member]));
}
const ruleMembers = [
  "name",
  "type",
  "hook",
  "algorithm",
  "action",
  "severity",
  "expression",
  "when",
  "tags",
  "outside_request",
  "uriSource",
  "description",
] as const;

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

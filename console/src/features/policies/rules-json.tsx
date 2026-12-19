import { z } from "zod";
import { zRuleInput } from "@/api/gen/zod.gen";
import type { FieldError, RuleInput } from "@/api/gen/types.gen";
import { fieldMessage } from "@/api/errors";
import { useI18n } from "@/i18n";
import { Textarea } from "@/ui/input";
import { maxRules, normalizeRule, type RuleProblem } from "./rules";

const ruleList = z.array(zRuleInput).min(1).max(maxRules);

export const formatRules = (rules: readonly RuleInput[]) => JSON.stringify(rules, null, 2);

/** What JSON text says: the rules it holds, or why it holds none (not JSON at all, or JSON of the wrong shape). */
export type ParsedRules = { rules: RuleInput[] } | { error: "syntax" | "shape" };

export function parseRules(text: string): ParsedRules {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return { error: "syntax" };
  }
  const result = ruleList.safeParse(value);
  return result.success ? { rules: result.data.map(normalizeRule) } : { error: "shape" };
}

/**
 * The whole draft as JSON. The text is the draft while it parses, so what is on screen is what Save sends; text that
 * does not parse leaves the draft as it last parsed, and the editor holds Save until it does.
 */
export function RulesJson({
  text,
  onTextChange,
  parsed,
  rules,
  problems,
}: {
  text: string;
  onTextChange: (text: string) => void;
  parsed: ParsedRules;
  rules: readonly RuleInput[];
  problems: { byRule: RuleProblem[]; overall: FieldError[] };
}) {
  const { t } = useI18n();
  return (
    <div className="grid gap-3 p-4">
      <Textarea
        aria-label={t.policies.viewJson}
        aria-invalid={"error" in parsed || undefined}
        value={text}
        onChange={(event) => onTextChange(event.target.value)}
        spellCheck={false}
        rows={22}
        className="font-mono text-[13px] leading-5"
      />
      {"error" in parsed ? (
        <p className="text-sm text-danger-text">{parsed.error === "syntax" ? t.policies.jsonInvalid : t.policies.jsonShape(maxRules)}</p>
      ) : null}
      {problems.overall.length + problems.byRule.length > 0 ? (
        <ul className="grid gap-1 text-sm">
          {problems.overall.map((problem) => (
            <li key={`overall:${problem.path}:${problem.code}`} className="text-danger-text">
              <span className="font-medium">{t.policies.wholeSet}</span> {fieldMessage(t, problem)}
            </li>
          ))}
          {problems.byRule.map(({ index, pointer, problem }) => (
            <li key={`${index}:${pointer}:${problem.code}`} className="text-danger-text">
              <span className="font-medium">{rules[index]?.name ?? `#${index + 1}`}</span>
              {pointer ? <code className="mx-1.5 font-mono text-[13px]">{pointer}</code> : " "}
              {fieldMessage(t, problem)}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

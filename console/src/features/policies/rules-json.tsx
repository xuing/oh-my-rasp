import { useState } from "react";
import { z } from "zod";
import { zRuleInput } from "@/api/gen/zod.gen";
import type { RuleInput } from "@/api/gen/types.gen";
import { useI18n } from "@/i18n";
import { Button } from "@/ui/button";
import { Textarea } from "@/ui/input";
import { Notice } from "@/ui/states";
import { maxRules, normalizeRule, type RuleProblem } from "./rules";

const ruleList = z.array(zRuleInput).min(1).max(maxRules);
const format = (rules: readonly RuleInput[]) => JSON.stringify(rules, null, 2);

/** The whole draft as JSON, for bulk edits; applied to the draft only when it parses as a list of rules. */
export function RulesJson({ rules, problems, onApply }: { rules: RuleInput[]; problems: RuleProblem[]; onApply: (rules: RuleInput[]) => void }) {
  const { t } = useI18n();
  const formatted = format(rules);
  const [text, setText] = useState(formatted);
  const [error, setError] = useState<string>();
  const messages: Record<string, string> = t.errors.field;

  const apply = () => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      setError(t.policies.jsonInvalid);
      return;
    }
    const result = ruleList.safeParse(parsed);
    if (!result.success) {
      setError(t.policies.jsonShape(maxRules));
      return;
    }
    setError(undefined);
    const next = result.data.map(normalizeRule);
    setText(format(next));
    onApply(next);
  };

  return (
    <div className="grid gap-3 p-4">
      <Textarea
        aria-label={t.policies.viewJson}
        value={text}
        onChange={(event) => setText(event.target.value)}
        spellCheck={false}
        rows={22}
        className="font-mono text-[13px] leading-5"
      />
      {error ? <Notice tone="danger">{error}</Notice> : null}
      {problems.length > 0 ? (
        <ul className="grid gap-1 text-sm">
          {problems.map(({ index, field, problem }) => (
            <li key={`${index}:${field}`} className="text-danger-text">
              <span className="font-medium">{rules[index]?.name ?? `#${index + 1}`}</span>
              {field ? <code className="mx-1.5 font-mono text-[13px]">{field}</code> : " "}
              {messages[problem.code] ?? t.errors.field.invalid}
            </li>
          ))}
        </ul>
      ) : null}
      <div className="flex justify-end">
        <Button size="sm" variant="primary" disabled={text === formatted} onClick={apply}>
          {t.policies.applyJson}
        </Button>
      </div>
    </div>
  );
}

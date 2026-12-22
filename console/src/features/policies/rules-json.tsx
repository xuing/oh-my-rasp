import type { FieldError, RuleInput } from "@/api/gen/types.gen";
import { fieldMessage } from "@/api/errors";
import { useI18n } from "@/i18n";
import { Textarea } from "@/ui/input";
import { maxRules, type ParsedRules, type RuleProblem } from "./rules";

function ShapeProblem({ parsed }: { parsed: Exclude<ParsedRules, { rules: RuleInput[] }> }) {
  const { t } = useI18n();
  switch (parsed.error) {
    case "syntax":
      return t.policies.jsonInvalid;
    case "count":
      return t.policies.jsonShape(maxRules);
    default:
      return (
        <>
          <code className="mr-1.5 font-mono text-[13px]">{parsed.pointer}</code>
          {parsed.error === "unknown"
            ? t.policies.jsonUnknown(parsed.keys.join(", "))
            : parsed.error === "contradiction"
              ? t.policies.jsonContradiction
              : t.policies.jsonMember}
        </>
      );
  }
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
        <p className="text-sm text-danger-text">
          <ShapeProblem parsed={parsed} />
        </p>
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

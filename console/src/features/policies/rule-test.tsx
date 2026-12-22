import { useQuery } from "@tanstack/react-query";
import { CircleCheck, CircleHelp, CircleX, FlaskConical } from "lucide-react";
import { useState } from "react";
import { errorMessage } from "@/api/errors";
import { listEventsOptions, testPolicyRuleMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { RuleCheck, RuleInput, RuleTestInput } from "@/api/gen/types.gen";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { Badge } from "@/ui/badge";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";
import { Input, Textarea } from "@/ui/input";
import { Segmented } from "@/ui/segmented";
import { Notice, Skeleton } from "@/ui/states";
import { RelativeTime } from "@/ui/time";
import { RuleActionBadge } from "./presentation";

type Source = "recorded" | "sample";

function parseAttributes(text: string): Record<string, unknown> | undefined | null {
  if (!text.trim()) return undefined;
  try {
    const value: unknown = JSON.parse(text);
    return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** Runs a rule, saved or not, against a recorded event on its hook or a hand-written one, and says whether it matches. */
export function RuleTest({ rule }: { rule: RuleInput }) {
  const { t } = useI18n();
  const [source, setSource] = useState<Source>("recorded");
  // A recorded event is picked from the rule's hook's recent events. A hook change clears the pick (coming back to the
  // hook does not restore it), and a pick that has left the recent list no longer counts.
  const [picked, setPicked] = useState<{ hook: string; id?: string }>({ hook: rule.hook });
  if (picked.hook !== rule.hook) setPicked({ hook: rule.hook });
  const [algorithm, setAlgorithm] = useState(rule.algorithm ?? "");
  const [message, setMessage] = useState("");
  const [attributesText, setAttributesText] = useState("{}");
  const recent = useQuery({
    ...listEventsOptions({ query: { hook: rule.hook, type: ["attack"], limit: 8 } }),
    enabled: source === "recorded" && Boolean(rule.hook),
  });
  const attributes = parseAttributes(attributesText);
  const eventId = picked.hook === rule.hook && recent.data?.items.some((event) => event.id === picked.id) ? picked.id : undefined;

  const request: RuleTestInput | undefined =
    source === "recorded"
      ? eventId
        ? { rule, event_id: eventId }
        : undefined
      : attributes === null
        ? undefined
        : { rule, event: { type: "attack", hook: rule.hook, algorithm: algorithm || undefined, message: message || undefined, attributes } };
  const requestKey = JSON.stringify(request ?? null);
  const test = useAction({ ...testPolicyRuleMutation(), meta: { invalidates: false } }, "inline");
  const [ranFor, setRanFor] = useState<string>();
  const run = () => {
    if (!request) return;
    setRanFor(requestKey);
    test.run({ body: request });
  };
  const fresh = ranFor === requestKey;

  return (
    <section className="grid gap-3" aria-labelledby="rule-test-title">
      <div className="grid gap-0.5">
        <h3 id="rule-test-title" className="flex items-center gap-2 text-sm font-medium">
          <FlaskConical className="size-4 text-fg-muted" />
          {t.policies.test}
        </h3>
        <p className="text-xs text-fg-muted">{t.policies.testHint}</p>
      </div>
      <Segmented
        label={t.policies.test}
        value={source}
        onValueChange={setSource}
        options={[
          { value: "recorded", label: t.policies.testRecorded },
          { value: "sample", label: t.policies.testSample },
        ]}
      />
      {source === "recorded" ? (
        <div className="grid gap-1.5">
          <p className="text-xs text-fg-muted">{t.policies.recentOnHook(rule.hook)}</p>
          {recent.isPending ? (
            <Skeleton className="h-24" />
          ) : recent.isError ? (
            <Notice tone="danger">{errorMessage(recent.error, t)}</Notice>
          ) : recent.data.items.length === 0 ? (
            <p className="rounded-md border border-dashed px-3 py-4 text-center text-sm text-fg-subtle">{t.policies.noRecent}</p>
          ) : (
            <div role="radiogroup" aria-label={t.policies.testRecorded} className="grid max-h-56 gap-1 overflow-y-auto">
              {recent.data.items.map((event) => (
                <button
                  key={event.id}
                  type="button"
                  role="radio"
                  aria-checked={eventId === event.id}
                  onClick={() => setPicked({ hook: rule.hook, id: event.id })}
                  className={cn(
                    "grid grid-cols-[1fr_auto] items-center gap-3 rounded-md border px-3 py-2 text-left text-sm transition-colors",
                    "hover:bg-surface-2 focus-visible:ring-2 focus-visible:ring-ring/40 focus-visible:outline-none",
                    eventId === event.id && "border-accent bg-accent-soft/40",
                  )}
                >
                  <span className="grid min-w-0">
                    <span className="truncate">{event.message || event.algorithm}</span>
                    {event.algorithm ? <code className="truncate font-mono text-xs text-fg-subtle">{event.algorithm}</code> : null}
                  </span>
                  <RelativeTime value={event.occurred_at} className="text-xs text-fg-subtle" />
                </button>
              ))}
            </div>
          )}
        </div>
      ) : (
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label={t.policies.algorithm}>
            {(control) => <Input {...control} value={algorithm} onChange={(event) => setAlgorithm(event.target.value)} spellCheck={false} />}
          </Field>
          <Field label={t.policies.message}>{(control) => <Input {...control} value={message} onChange={(event) => setMessage(event.target.value)} />}</Field>
          <Field label={t.policies.attributes} className="sm:col-span-2" error={attributes === null ? t.policies.attributesInvalid : undefined}>
            {(control) => (
              <Textarea
                {...control}
                value={attributesText}
                onChange={(event) => setAttributesText(event.target.value)}
                rows={4}
                spellCheck={false}
                className="font-mono text-[13px]"
              />
            )}
          </Field>
        </div>
      )}
      <div className="flex flex-wrap items-center gap-3">
        <Button type="button" onClick={run} disabled={!request} pending={test.isPending}>
          {t.policies.runTest}
        </Button>
        <div aria-live="polite" className="flex flex-wrap items-center gap-2 text-sm">
          {fresh && test.isSuccess ? (
            <>
              <Badge tone={test.data.matched ? "accent" : "neutral"}>
                {test.data.matched ? t.policies.matched : test.data.unobserved ? t.policies.undecided : t.policies.notMatched}
              </Badge>
              {test.data.matched ? (
                <>
                  <RuleActionBadge action={test.data.action} />
                  <span className="text-fg-muted">{t.policies.confidence(test.data.confidence)}</span>
                </>
              ) : null}
            </>
          ) : fresh && test.isError ? (
            <span className="text-danger-text">{errorMessage(test.error, t)}</span>
          ) : null}
        </div>
      </div>
      {fresh && test.isSuccess && test.data.checks.length > 0 ? (
        <ul className="grid gap-2 rounded-lg border bg-surface-2 p-3 text-sm">
          {test.data.checks.map((check, index) => (
            <Check key={index} check={check} />
          ))}
        </ul>
      ) : null}
    </section>
  );
}

/** One thing the rule asks of the event, and, where they differ, what the event holds instead. */
function Check({ check }: { check: RuleCheck }) {
  const { t } = useI18n();
  const label =
    check.path === "/hook"
      ? t.policies.hook
      : check.path === "/algorithm"
        ? t.policies.algorithm
        : check.path === "/expression"
          ? t.policies.expression
          : t.policies.condition;
  return (
    <li className="grid grid-cols-[1rem_6rem_minmax(0,1fr)] items-baseline gap-x-2">
      {check.matched ? (
        <CircleCheck aria-label={t.policies.matched} className="size-4 translate-y-0.5 text-accent-text" />
      ) : check.unobserved ? (
        <CircleHelp aria-label={t.policies.undecided} className="size-4 translate-y-0.5 text-fg-muted" />
      ) : (
        <CircleX aria-label={t.policies.notMatched} className="size-4 translate-y-0.5 text-danger-text" />
      )}
      <span className="text-fg-muted">{label}</span>
      <span className="grid min-w-0 gap-0.5">
        <code className="font-mono text-[13px] break-words">{check.expected}</code>
        {check.matched ? null : check.unobserved ? (
          <span className="text-xs text-fg-muted">{t.policies.uriNotRecorded}</span>
        ) : check.actual === undefined ? (
          <span className="text-xs text-fg-muted">{t.policies.eventHasNothing}</span>
        ) : (
          <span className="text-xs text-fg-muted">
            {t.policies.eventHas} <code className="font-mono break-words text-fg">{check.actual}</code>
          </span>
        )}
      </span>
    </li>
  );
}

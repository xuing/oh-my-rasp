import type { AlertCondition, AlertConditionField, AlertConditionOperator, AlertEventType } from "@/api/gen/types.gen";
import { zAlertEventType, zVulnerabilitySeverity } from "@/api/gen/zod.gen";

const textOperators = [
  "equals",
  "not_equals",
  "contains",
  "not_contains",
  "starts_with",
  "ends_with",
  "matches",
] as const satisfies readonly AlertConditionOperator[];

/** What each field can be compared with: severities are ordered, types are a closed set, hooks and algorithms are text. */
export const operatorsFor: Record<AlertConditionField, readonly AlertConditionOperator[]> = {
  severity: ["at_least", "equals", "not_equals"],
  type: ["equals", "not_equals"],
  hook: textOperators,
  algorithm: textOperators,
};

/** Fields whose value comes from a closed list, and that list. */
export const valuesFor: Partial<Record<AlertConditionField, readonly string[]>> = {
  severity: zVulnerabilitySeverity.options,
  type: zAlertEventType.options,
};

/** A condition the editor can show: an operator the field does not offer (stored before the list narrowed) is kept, not dropped. */
export function operatorOptions(condition: AlertCondition): readonly AlertConditionOperator[] {
  const offered = operatorsFor[condition.field];
  return offered.includes(condition.operator) ? offered : [...offered, condition.operator];
}

/** A new condition for a field: its first operator, and its first value when the values are a closed list. */
export function blankCondition(field: AlertConditionField): AlertCondition {
  return { field, operator: operatorsFor[field][0] ?? "equals", value: valuesFor[field]?.[0] ?? "" };
}

/** Changing a condition's field keeps what still makes sense and resets the rest. */
export function withField(condition: AlertCondition, field: AlertConditionField): AlertCondition {
  const blank = blankCondition(field);
  const operator = operatorsFor[field].includes(condition.operator) ? condition.operator : blank.operator;
  const values = valuesFor[field];
  const value = values ? (values.includes(condition.value) ? condition.value : blank.value) : valuesFor[condition.field] ? "" : condition.value;
  return { field, operator, value };
}

export const eventTypes: readonly AlertEventType[] = zAlertEventType.options;

import type { z } from "zod";
import type { Catalog } from "@/i18n/catalog";

/** One invalid field, addressed by JSON pointer into the request body ("/rules/0/hook"). */
export type FieldError = { path: string; code: string; message: string };

/**
 * Every failed API call becomes an ApiError. `code` is the machine code from
 * the server envelope (or a client-side one for network failures), so callers
 * branch on it, never on message text.
 */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly fields: readonly FieldError[];

  constructor(status: number, code: string, message: string, fields: readonly FieldError[] = []) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.fields = fields;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseFields(value: unknown): FieldError[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) =>
    isRecord(item) && typeof item.path === "string" && typeof item.message === "string"
      ? [{ path: item.path, code: typeof item.code === "string" ? item.code : "invalid", message: item.message }]
      : [],
  );
}

const fieldCodes: Partial<Record<string, (issue: z.core.$ZodIssue) => string>> = {
  invalid_type: (issue) => (issue.input === undefined ? "required" : "invalid_type"),
  too_small: (issue) => ("origin" in issue && issue.origin === "string" ? "too_short" : "out_of_range"),
  too_big: (issue) => ("origin" in issue && issue.origin === "string" ? "too_long" : "out_of_range"),
  invalid_format: () => "invalid_format",
};

const pointer = (path: PropertyKey[]) => path.map((key) => "/" + String(key).replaceAll("~", "~0").replaceAll("/", "~1")).join("");

/**
 * The generated client checks each request against the contract before sending it. A request it refuses reads like
 * the server's own refusal: an invalid_request whose pointers are relative to the body or query, so a form places each
 * on its field and nothing claims the server could not be reached.
 */
export function refusedBeforeSending(error: z.ZodError): ApiError {
  return new ApiError(
    400,
    "invalid_request",
    "",
    error.issues.map((issue) => ({ path: pointer(issue.path.slice(1)), code: fieldCodes[issue.code]?.(issue) ?? "invalid", message: issue.message })),
  );
}

/** Parse whatever the server sent (envelope, text, nothing) into an ApiError. */
export function toApiError(status: number, body: unknown): ApiError {
  if (isRecord(body) && typeof body.error === "string") {
    const message = typeof body.message === "string" ? body.message : body.error;
    return new ApiError(status, body.error, message, parseFields(body.fields));
  }
  return new ApiError(status, status === 0 ? "network_error" : "unexpected_response", typeof body === "string" ? body : "");
}

export function isApiError(error: unknown, code?: string): error is ApiError {
  return error instanceof ApiError && (code === undefined || error.code === code);
}

/**
 * A write that lost an optimistic-concurrency race: the server names the `expected_…` token it rejected. The caller
 * refetches and asks the person to review the latest state, instead of reporting a rule violation.
 */
export function isStale(error: unknown): error is ApiError {
  return isApiError(error, "conflict") && error.fields.some((field) => field.path.startsWith("/expected_"));
}

/** Sentences a call site knows better than the generic ones, keyed by error code (e.g. `conflict` on delete). */
export type ErrorOverrides = Partial<Record<string, string>>;

/** The sentence to show a person, always in their language: server prose is English and never shown. */
export function errorMessage(error: unknown, t: Catalog, overrides?: ErrorOverrides): string {
  if (!(error instanceof ApiError)) return t.errors.unexpected;
  const override = overrides?.[error.code];
  if (override) return override;
  switch (error.code) {
    case "network_error":
      return t.errors.network;
    case "invalid_credentials":
      return t.errors.invalidCredentials;
    case "login_locked":
      return t.errors.loginLocked;
    case "rate_limited":
      return t.errors.rateLimited;
    case "unauthorized":
      return t.errors.sessionExpired;
    case "forbidden":
      return t.errors.forbidden;
    case "not_found":
      return t.errors.notFound;
    case "conflict":
      return t.errors.conflict;
    case "invalid_request":
    case "invalid_json":
      return error.fields.length > 0 ? t.errors.invalidFields(error.fields.length) : t.errors.invalid;
    case "unavailable":
      return t.errors.unavailable;
    default:
      return error.status >= 500 ? t.errors.server : t.errors.unexpected;
  }
}

/**
 * Field errors keyed by form field name, in the reader's language. A pointer "/rules/0/hook" becomes "rules.0.hook",
 * the name react-hook-form uses for the same input. Codes the console does not know read as a generic "not valid".
 */
export function fieldErrorMap(error: unknown, t: Catalog): Record<string, string> {
  if (!(error instanceof ApiError)) return {};
  return Object.fromEntries(error.fields.map((field) => [field.path.replace(/^\//, "").replaceAll("/", "."), fieldMessage(t, field)]));
}

/** What a field problem's code says to the reader; a code the console does not know reads as a generic "not valid". */
export function fieldMessage(t: Catalog, { code }: { code: string }): string {
  const messages: Record<string, string> = t.errors.field;
  return messages[code] ?? t.errors.field.invalid;
}

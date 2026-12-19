import { QueryClient } from "@tanstack/react-query";
import { expireSession, sessionToken, sessionUserId, subscribeSession } from "@/lib/session";
import { z } from "zod";
import { ApiError, refusedBeforeSending, toApiError } from "./errors";
import { client } from "./gen/client.gen";
import { invalidatingMutationCache } from "./write-invalidation";

function bearerToken(request: Request | undefined): string | undefined {
  const header = request?.headers.get("Authorization");
  return header?.startsWith("Bearer ") ? header.slice("Bearer ".length) : undefined;
}

client.setConfig({ auth: () => sessionToken() });

client.interceptors.error.use((error, response, request) => {
  if (error instanceof DOMException && error.name === "AbortError") return error;
  if (error instanceof ApiError) return error;
  if (error instanceof z.ZodError && !response) return refusedBeforeSending(error);
  if (!response) return new ApiError(0, "network_error", error instanceof Error ? error.message : "");
  if (response.ok) {
    // The body parsed but failed the generated response schema: the server and console disagree.
    console.error("Response did not match the API contract", request?.url, error);
    return new ApiError(response.status, "unexpected_response", "");
  }
  const apiError = toApiError(response.status, error);
  const token = bearerToken(request);
  if (apiError.code === "unauthorized" && token) expireSession(token);
  return apiError;
});

function isClientError(error: unknown): boolean {
  return error instanceof ApiError && error.status >= 400 && error.status < 500;
}

export const queryClient: QueryClient = new QueryClient({
  mutationCache: invalidatingMutationCache(() => queryClient),
  defaultOptions: {
    queries: {
      staleTime: 15_000,
      retry: (failures, error) => !isClientError(error) && failures < 2,
      refetchOnWindowFocus: true,
    },
    mutations: { retry: false },
  },
});

// Another person now holds the session (signed in from another tab): nothing the previous one had open may stay, not
// its cache, not a draft, not a request still in flight, so the page starts over as the new person. Signing out
// clears the cache and leaves for the sign-in page.
subscribeSession((next, previous) => {
  const [before, after] = [sessionUserId(previous), sessionUserId(next)];
  if (before !== undefined && after !== undefined && before !== after) window.location.reload();
  else if (before !== after) queryClient.clear();
  else if (previous.kind === "expired" && next.kind === "active") void queryClient.invalidateQueries();
});

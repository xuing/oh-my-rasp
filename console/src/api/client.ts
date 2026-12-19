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
    // A write's answer can hold a secret or a session token: once the screen that showed it lets go, nothing keeps it.
    mutations: { retry: false, gcTime: 0 },
  },
});

// Answers belong to the person they were fetched for. A change of person (signed in as someone else here or in another
// tab, or signed out) removes them all before anything renders again, so a shell mounting after the change cannot read
// them, and a request still on its way for the previous person is cancelled with its query. The signed-in shell
// then loads the page afresh. The same person signing in again after their session expired keeps what is on screen,
// which refreshes.
subscribeSession((next, previous) => {
  if (sessionUserId(next) !== sessionUserId(previous)) queryClient.removeQueries();
  else if (previous.kind === "expired" && next.kind === "active") void queryClient.invalidateQueries();
});

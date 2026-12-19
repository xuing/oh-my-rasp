import { createClient, createConfig } from "../src/api/gen/client";
import { login, logout } from "../src/api/gen/sdk.gen";
import { adminCredentials, baseURL } from "./env";
import { recordCreation } from "./owned";

/**
 * A client for the suite's own API calls (seeding, test setup, teardown), separate from the browser's. Everything it
 * creates goes into the run's ownership ledger as the answer arrives.
 */
export async function adminClient() {
  const client = createClient(createConfig({ baseUrl: baseURL, throwOnError: true }));
  client.interceptors.response.use(async (response, request) => {
    await recordCreation(request.method, request.url, response.status, () => response.clone().json());
    return response;
  });
  const { data } = await login({ client, body: adminCredentials(), throwOnError: true });
  client.setConfig({ auth: () => data.session.token });
  return { client, session: data.session };
}

export type Client = Awaited<ReturnType<typeof adminClient>>["client"];

/** Ends a session by its token; one that already ended (signed out in a test, expired) is fine. */
export async function signOut(token: string) {
  const client = createClient(createConfig({ baseUrl: baseURL, auth: () => token }));
  await logout({ client });
}

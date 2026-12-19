import { createClient, createConfig } from "../src/api/gen/client";
import { login } from "../src/api/gen/sdk.gen";
import { adminCredentials, baseURL } from "./env";

/** A client for the suite's own API calls (seeding, teardown), separate from the browser's. */
export async function adminClient() {
  const client = createClient(createConfig({ baseUrl: baseURL, throwOnError: true }));
  const { data } = await login({ client, body: adminCredentials(), throwOnError: true });
  client.setConfig({ auth: () => data.session.token });
  return { client, session: data.session };
}

export type Client = Awaited<ReturnType<typeof adminClient>>["client"];

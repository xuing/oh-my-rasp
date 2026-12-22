import type {
  HeartbeatAgentData,
  HeartbeatAgentResponses,
  IngestAttackEventData,
  IngestAttackEventResponses,
  IngestBaselineFindingData,
  IngestBaselineFindingResponses,
  IngestDependencyData,
  IngestDependencyResponses,
  IngestHookEventData,
  IngestHookEventResponses,
  RegisterAgentData,
  RegisterAgentResponses,
} from "../src/api/gen/types.gen";
import { baseURL } from "./env";
import { recordCreation } from "./owned";

/**
 * The suite playing an agent: the daemon's side of the protocol, sent the way the daemon sends it, authenticated with an
 * application's credentials. The console's generated client serves the console's own operations and validates what it
 * sends against them; it is not the agent's client.
 */
export function agentClient(applicationId: string, secret: string) {
  async function send<T>(path: string, body: unknown): Promise<T> {
    const response = await fetch(new URL(path, baseURL), {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-OhMyRasp-App-ID": applicationId, "X-OhMyRasp-App-Secret": secret },
      body: JSON.stringify(body),
    });
    if (!response.ok) throw new Error(`POST ${path} answered ${response.status}: ${await response.text()}`);
    await recordCreation("POST", response.url, response.status, () => response.clone().json());
    return (await response.json()) as T;
  }
  return {
    register: (body: RegisterAgentData["body"]) => send<RegisterAgentResponses[201]>("/api/v1/agents/register", body),
    heartbeat: (agentId: string, body: HeartbeatAgentData["body"]) =>
      send<HeartbeatAgentResponses[200]>(`/api/v1/agents/${encodeURIComponent(agentId)}/heartbeat`, body),
    attack: (body: IngestAttackEventData["body"]) => send<IngestAttackEventResponses[202]>("/api/v1/events/attack", body),
    hook: (body: IngestHookEventData["body"]) => send<IngestHookEventResponses[202]>("/api/v1/events/hook", body),
    dependency: (body: IngestDependencyData["body"]) => send<IngestDependencyResponses[202]>("/api/v1/dependencies", body),
    finding: (body: IngestBaselineFindingData["body"]) => send<IngestBaselineFindingResponses[202]>("/api/v1/baseline-findings", body),
  };
}

#!/usr/bin/env python3
"""Records the fixtures of this directory from the API of release v0.4.0.

    OHMYRASP_POSTGRES_DSN=... OHMYRASP_CLICKHOUSE_DSN=... \\
      record.py API_BINARY OUT_DIR PG_DUMP...

API_BINARY is ohmyrasp-api built from the tag v0.4.0, the DSNs name two empty
databases, and PG_DUMP is the command that dumps that PostgreSQL database.
Each fixture is what the release itself wrote, through its own API:

  seeded.sql      an installation after its first start
  rolled_out.sql  then two agents registered and a policy rolled out to all
  canary.sql      then its next version put on 25% of the application's
                  agents, with agents inside the 25% and outside it

Ids are random, so after recording again, update the ones that
upgrade_integration_test.go names.
"""
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

ADMIN = {"email": "admin@ohmyrasp.local", "password": "change-me-v040"}
ADDRESS = "127.0.0.1:18391"


def call(method, path, body=None, headers=None):
    request = urllib.request.Request(f"http://{ADDRESS}{path}", method=method, data=json.dumps(body or {}).encode() if method != "GET" else None,
                                     headers={"Content-Type": "application/json", **(headers or {})})
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)


def wait_until_healthy(api):
    for _ in range(100):
        if api.poll() is not None:
            sys.exit("the API stopped before it served")
        try:
            return call("GET", "/healthz")
        except (urllib.error.URLError, ConnectionError):
            time.sleep(0.2)
    sys.exit("the API never became healthy")


def bucket(agent_id):
    """The canary bucket of the v0.4.0 Java agent: Math.floorMod(id.hashCode(), 100)."""
    value = 0
    for char in agent_id:
        value = (value * 31 + ord(char)) & 0xFFFFFFFF
    return (value - (1 << 32) if value >= 1 << 31 else value) % 100


def rule(number):
    return {"id": f"rule_{number}", "name": f"rule {number}", "hook": "command", "algorithm": "command_userinput",
            "action": "block", "severity": "high", "expression": "true"}


def main():
    binary, out, *pg_dump = sys.argv[1:]

    def dump(name):
        text = subprocess.run([*pg_dump, "--data-only", "--inserts", "--column-inserts", "--schema=public", "--exclude-table=schema_migrations"],
                              check=True, capture_output=True, text=True).stdout
        with open(os.path.join(out, name + ".sql"), "w", encoding="utf-8") as fixture:
            for line in text.splitlines():
                if line.startswith("INSERT INTO "):
                    fixture.write(re.sub(r"^INSERT INTO public\.", "INSERT INTO ", line) + "\n")

    api = subprocess.Popen([binary], env={**os.environ, "OHMYRASP_AUTO_MIGRATE": "true", "OHMYRASP_API_ADDR": ADDRESS,
                                          "OHMYRASP_ALERT_DELIVERY_ENABLED": "false",
                                          "OHMYRASP_BOOTSTRAP_ADMIN_EMAIL": ADMIN["email"], "OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD": ADMIN["password"]},
                           stdout=subprocess.DEVNULL)
    try:
        wait_until_healthy(api)
        dump("seeded")

        admin = {"Authorization": "Bearer " + call("POST", "/api/v1/auth/login", ADMIN)["session"]["token"]}
        secret = call("POST", "/api/v1/applications/app_default/secret/rotate", headers=admin)["secret"]

        def register(host):
            return call("POST", "/api/v1/agents/register", {"environment_id": "env_default", "hostname": host, "runtime": "java", "version": "0.4.0"},
                        {"X-OhMyRasp-App-ID": "app_default", "X-OhMyRasp-App-Secret": secret})["id"]

        agents = [register("host-a"), register("host-b")]
        policy = "/api/v1/policies/" + call("POST", "/api/v1/policies", {"name": "Baseline", "description": "blocks command injection"}, admin)["id"]
        call("POST", policy + "/versions", {"rules": [rule(1)]}, admin)
        call("POST", policy + "/rollout", {"version": 1, "canary_percent": 100}, admin)
        dump("rolled_out")

        call("POST", policy + "/versions", {"rules": [rule(1), rule(2)]}, admin)
        call("POST", policy + "/rollout", {"version": 2, "canary_percent": 25, "application_id": "app_default"}, admin)
        while len({bucket(agent) < 25 for agent in agents}) < 2:
            agents.append(register("host-" + chr(ord("a") + len(agents))))
        dump("canary")
        print("policy", policy.rsplit("/", 1)[1], *(f"{agent} in bucket {bucket(agent)}" for agent in agents), sep="\n")
    finally:
        api.terminate()
        api.wait(timeout=30)


if __name__ == "__main__":
    main()

"""Run the upstream Spring PetClinic REST image and measure validated CRUD calls on loopback."""
import argparse
import http.client
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from measurements import latency_summary, verify_block_mode

IMAGE = "springcommunity/spring-petclinic-rest@sha256:60d93da3a57c7aef6e0e6a16a99eb9429bb122e83dda40681bd8c1244721e0bd"


def client():
    conn = http.client.HTTPConnection("127.0.0.1", 9966, timeout=10)
    times = []

    def request(method, path, status, payload=None):
        started = time.perf_counter_ns()
        body = json.dumps(payload) if payload is not None else None
        conn.request(method, "/petclinic/api/" + path, body, {"Content-Type": "application/json"})
        response = conn.getresponse()
        content = response.read()
        if response.status != status:
            raise RuntimeError(f"{method} {path}: HTTP {response.status}: {content[:256]!r}")
        times.append((time.perf_counter_ns() - started) / 1e6)
        return json.loads(content) if content else None

    try:
        for _ in range(250):
            try:
                if not request("GET", "owners", 200):
                    raise RuntimeError("upstream H2 seed data missing")
                break
            except (ConnectionRefusedError, ConnectionResetError):
                conn.close()
                time.sleep(0.25)
        else:
            raise RuntimeError("PetClinic startup timed out")
        times.clear()
        for _ in range(100):
            owner = {"firstName": "Alex", "lastName": "Report", "address": "Main Street",
                     "city": "Kyoto", "telephone": "1234567890"}
            created = request("POST", "owners", 201, owner)
            path = f"owners/{created['id']}"
            assert request("GET", path, 200)["firstName"] == owner["firstName"]
            owner["city"] = "Osaka"
            request("PUT", path, 204, owner)
            found = request("GET", "owners?lastName=Report", 200)
            assert [(o["id"], o["city"]) for o in found] == [(created["id"], "Osaka")]
            request("DELETE", path, 204)
    finally:
        conn.close()
    print(json.dumps(latency_summary(times)))


def run(agent, client_image, protected):
    uid = f"{os.getuid()}:{os.getgid()}"
    with tempfile.TemporaryDirectory(prefix="petclinic-replay-") as tmp:
        args = ["docker", "run", "-d", "--network", "none", "-u", uid, "-v", f"{tmp}:/results"]
        if protected:
            args += ["-v", f"{agent}:/agent.jar:ro", "-e", "JAVA_TOOL_OPTIONS=-javaagent:/agent.jar "
                     "-Dohmyrasp.standalone=true -Dohmyrasp.mode=block -Dohmyrasp.control=none "
                     "-Dohmyrasp.log=/results/events.jsonl -Dohmyrasp.log.sync=true"]
        container = subprocess.check_output([*args, IMAGE], text=True).strip()
        try:
            result = subprocess.run(["docker", "run", "--rm", "-u", uid, "--network", "container:" + container,
                                     "-v", f"{Path(__file__).resolve().parent}:/replay:ro", client_image,
                                     "python3", "/replay/petclinic.py", "--client"], check=True, text=True, stdout=subprocess.PIPE)
            summary = json.loads(result.stdout)
        except subprocess.CalledProcessError:
            subprocess.run(["docker", "logs", "--tail", "50", container], check=False)
            raise
        finally:
            subprocess.run(["docker", "rm", "-f", container], check=True, stdout=subprocess.DEVNULL)
        if protected:
            verify_block_mode(Path(tmp) / "events.jsonl")
        return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", action="store_true")
    parser.add_argument("--agent", type=Path)
    parser.add_argument("--client-image")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.client:
        client()
    else:
        base, protected = (run(args.agent.resolve(strict=True), args.client_image, active) for active in (False,True))
        data = {"image": IMAGE, "baseline": base, "protected": protected,
                "overhead_ms": {k: protected[k]-base[k] for k in base if k.endswith("_ms")}}
        result = json.dumps(data, indent=2)
        args.out.with_suffix(".tmp").write_text(result + "\n")
        args.out.with_suffix(".tmp").replace(args.out)
        print(result)

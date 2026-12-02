"""Run the same verified report workflow against baseline and protected Spring Boot servers."""
import http.client
import json
import math
from pathlib import Path
import subprocess
import tempfile
import time


def run(protected, work):
    log = work / "events.jsonl"
    options = (["-javaagent:/agent.jar", "-Dohmyrasp.standalone=true", "-Dohmyrasp.mode=block",
                "-Dohmyrasp.log.sync=true", f"-Dohmyrasp.log={log}"] if protected else [])
    proc = subprocess.Popen(["java", *options, "-cp", "/replay/build/install/benign/lib/*",
                             "io.ohmyrasp.replay.ReportApplication", "--server.address=127.0.0.1",
                             "--server.port=18080"])
    conn = http.client.HTTPConnection("127.0.0.1", 18080, timeout=10)
    timings = []

    def request(method, path, body=None, content_type="application/json"):
        start = time.perf_counter_ns()
        conn.request(method, path, body, {"Content-Type": content_type})
        response = conn.getresponse()
        result = response.read()
        if response.status != 200:
            raise RuntimeError(f"{method} {path}: HTTP {response.status}, {result[:256]!r}")
        timings.append((time.perf_counter_ns() - start) / 1e6)
        return result

    try:
        for _ in range(300):
            if proc.poll() is not None:
                raise RuntimeError("application exited during startup")
            try:
                request("GET", "/search?term=warmup")
                break
            except ConnectionRefusedError:
                conn.close()
                time.sleep(0.2)
        else:
            raise RuntimeError("application startup timed out")
        timings.clear()
        for i in range(100):
            title = f"Report {i}"
            for method in ["POST", "PUT"]:
                if method == "PUT":
                    title += " revised"
                payload = json.dumps({"id": i, "title": title})
                assert json.loads(request(method, "/reports", payload)) == 1
            assert json.loads(request("GET", f"/search?term={i}")) == [title]
            assert f"<h1>{title}</h1>".encode() in request("GET", f"/reports/{i}")
            name = ["chart.png", "orders.csv", "invoice.pdf"][i % 3]
            upload = f'--part\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n\r\nsample\r\n--part--\r\n'
            receipt = json.loads(request("POST", "/attachments", upload, "multipart/form-data; boundary=part"))
            assert receipt == {"filename": name, "bytes": 6}
            assert json.loads(request("DELETE", f"/reports/{i}")) == 1
    finally:
        conn.close()
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    if protected:
        events = [json.loads(line) for line in log.read_text().splitlines() if line.strip()]
        if not events or any(e.get("algorithm") for e in events):
            raise RuntimeError(f"unexpected agent event stream: {[e.get('algorithm') for e in events if e.get('algorithm')]}")
    timings.sort()
    return {"requests": len(timings), **{f"p{p}_ms": timings[math.ceil(len(timings)*p/100)-1] for p in (50, 95, 99)}}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        base = run(False, Path(work))
        agent = run(True, Path(work))
    result = {"baseline": base, "protected": agent,
              "overhead_ms": {k: agent[k] - base[k] for k in base if k.endswith("_ms")}}
    path = Path("/results/spring-replay.json")
    path.with_suffix(".tmp").write_text(json.dumps(result, indent=2) + "\n")
    path.with_suffix(".tmp").replace(path)
    print(json.dumps(result))

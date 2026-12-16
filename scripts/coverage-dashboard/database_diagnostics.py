"""Read only the verified database setup sequence and the two executions of the same SQL test classes."""
import hashlib
import json

from handoff_outcomes import RUN, SHA

ARMS = ("baseline", "block")


def require(condition):
    if not condition:
        raise ValueError("Unbound database diagnostic")


def count(value):
    require(type(value) is int and 0 <= value < 2**31)
    return value


def bound(raw, path, key):
    body = raw(path)
    require(hashlib.sha256(body).hexdigest() == key)
    return json.loads(body)


def scheduler(row, checks, archive, meta, raw):
    """Count only Derby reads on the scheduler thread during this test's scheduler lifetime."""
    key = row["derby_waits"]
    require(SHA.fullmatch(key))
    data = bound(raw, checks / "quartz-reversed-full" / ("derby-" + key + ".json"), key)
    require(data["build"] == meta["agent_sha256"] and data["run"] == row["run"]
            and data["threshold_ms"] == 20 and meta["selected_arms"] == ["block", "baseline"])
    before = data["arms"]["baseline"]
    metrics = dict(expected=count(before["expected"]), observed=count(before["observed"]),
                   sql_tests=count(data["sql_tests"]))
    require(metrics["expected"] > metrics["observed"] and metrics["sql_tests"] > 0)
    for arm in ARMS:
        observation = data["arms"][arm]
        folder = archive / "jvm-evidence" / row["run"] / "quartz" / arm
        require(meta["phases"]["quartz/" + arm]["files_sha256"] == observation["phase"])
        files = bound(raw, folder / "files.json", observation["phase"])
        require(observation["junit"] == files["junit.zip"] and SHA.fullmatch(observation["jfr"])
                and observation["jfr"] in {h for p, h in files.items() if p.startswith("jvm/jfr/") and p.endswith(".jfr")})
        start, stop = observation["start"], observation["stop"]
        require(type(start) is int and type(stop) is int and 0 < start < stop)
        span = count(stop - start)
        end = wait = 0
        threads = set()
        for interval in observation["reads"]:
            left, right = count(interval["begin"]), count(interval["end"])
            require(end <= left < right <= span)
            threads.add(count(interval["thread"]))
            wait += right - left
            end = right
        require(len(threads) <= 1)
        metrics[arm + "_ms"] = round(wait / 1000)
        metrics[arm + "_span_ms"] = round(span / 1000)
    return metrics


def setup(row, checks, meta, raw):
    folder = checks / "quartz-database-fixture" / "original"
    sequence = bound(raw, folder / "jdbc-sequence.json", row["jdbc_sequence"])
    require(sequence["agent"] == meta["agent_sha256"] and sequence["run"] == row["run"]
            and sequence["startup"] == row["receipt"] and SHA.fullmatch(row["receipt"])
            and SHA.fullmatch(sequence["driver"]) and SHA.fullmatch(sequence["control"]))
    detail = bound(raw, folder / "verified-startup" / (row["receipt"] + ".json"), row["receipt"])
    require(detail["agent"] == sequence["agent"] and detail["full"]["run"] == row["run"])
    for arm in ARMS:
        original = detail["full"]["checks"][arm]
        require(original["phase"] == sequence["phases"][arm] == meta["phases"]["quartz/" + arm]["files_sha256"]
                and original["failed"] == row["observations"][arm]["failed"])
    crash, = detail["full"]["checks"]["baseline"]["native"]
    require(crash["exit"] == 1 and crash["same_trace_in_junit"] is True
            and crash["ready"] is False and crash["oom"] is False)
    lines = sequence["lines"]
    require(0 < count(lines["put"]) < count(lines["start"]) < count(lines["connect"]))
    first, *later = sequence["tests"]
    require(first["status"] == "start" and len(later) == row["observations"]["baseline"]["failed"] - 1
            and len({t["test"] for t in sequence["tests"]}) == len(sequence["tests"])
            and all(SHA.fullmatch(t["test"]) for t in sequence["tests"]))
    position = count(first["position"])
    require(later and all(t["status"] == "port" and count(t["position"]) == position + i
                          for i, t in enumerate(later, 1)))
    return dict(ports=len(later), start_ms=count(first["ms"]), later_ms=sum(count(t["ms"]) for t in later))


def reversed_order(row, checks, archive, meta, stamp, raw):
    """Require identical test identities, including multiplicities, before comparing the two configurations."""
    key = row["sql_recheck"]
    require(SHA.fullmatch(key))
    folder = checks / "quartz-sql-classes" / "isolated"
    doc = bound(raw, folder / ("recheck-" + key + ".json"), key)
    run = doc["run"]
    require(doc["original"] == row["run"] and RUN.fullmatch(run) and run > row["run"]
            and doc["build"] == meta["agent_sha256"] and doc["manifests"][row["run"]] == stamp)
    new_stamp = doc["manifests"][run]
    second = bound(raw, archive / "jvm-evidence" / run / "run.json", new_stamp)
    require(second["agent_sha256"] == doc["build"] and second["state"] == "complete"
            and second["selected_apps"] == ["quartz"] and meta["selected_arms"] == list(ARMS)
            and second["selected_arms"] == doc["order"] == list(reversed(ARMS)))
    require(second["apps_sha256"] != meta["apps_sha256"])
    tests = count(doc["totals"][run]["baseline"]["tests"])
    require(tests > 0)
    metrics = dict(tests=tests)
    for arm in ARMS:
        change = doc["changes"][arm]
        require(change["same_tests"] is True and count(change["missing"]) == count(change["added"]) == 0)
        for rid, manifest in ((row["run"], meta), (run, second)):
            side = doc["totals"][rid][arm]
            require(side["phase"] == manifest["phases"]["quartz/" + arm]["files_sha256"]
                    and count(side["tests"]) == tests == sum(count(side[k]) for k in ("passed", "failed", "skipped"))
                    and count(side["events"]) == 0 and bool(count(side["agent_starts"])) == (arm == "block"))
        for outcome in ("passed", "failed", "skipped"):
            metrics[arm + "_" + outcome] = doc["totals"][run][arm][outcome]
    return run, new_stamp, metrics

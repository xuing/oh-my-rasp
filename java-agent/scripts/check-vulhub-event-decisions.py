#!/usr/bin/env python3
"""Recheck retained block decisions offline. Requires the built agent JAR and a JDK 17+.

Scans all Vulhub event files under --logs-dir, including exploratory runs, and hands the operand of each
recorded block to the agent's hook entry points again. Each historical block is either tested or given a
skip reason. Prints aggregates and writes a report without original inputs. Exit 1 for mismatches (or changed
records with --compare-report), benign alerts, or unresolved records with --require-complete; 2 for invalid
input. No vulnerable application or shell script runs.

Recordings of the older agents stay readable. Their events name the hooked method, and their rule ids start with
java8_, java11_ or java17_. Rule names and reasons have changed since, so such a block matches when the agent
still blocks its operand; the report names the rule that does. A block recorded in the present event shape must
come out with the same rule and the same details.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import subprocess
import sys
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/evidence"))
import evidence_probe  # noqa: E402

JDBC, JNDI = ("beforeJdbcConnect", ("url",), ""), ("jndiRoute", ("operation", "name"), "\0")
SCRIPT = ("beforeExpressionEvaluation", ("engine", "expression"), "\0")
# Rule id -> the hook entry point that decides it, the recorded details that make its operand, and what joins them.
# Only rules whose details hold the whole operand are listed. Summaries of entire requests, call stacks or argv
# are not equivalent arguments.
OPERANDS = {
    "archive_traversal": ("archiveWrite", ("entry", "target"), " -> "),
    "deserialization_blacklist": ("streamTypeName", ("class",), ""),
    "deserialization_gadget": ("streamTypeName", ("class",), ""),
    "fileUpload_multipart_script": ("beforeFileUpload", ("filename",), ""),
    "javascript_runtime": SCRIPT,
    "script_runtime": SCRIPT,
    "jdbc_derby_code_loading": JDBC,
    "jdbc_h2_init": JDBC,
    "jdbc_mysql_deserialization": JDBC,
    "jndi_disable_all": JNDI,
    "jndi_jaas_config": JNDI,
    "readFile_unwanted": ("beforeFileRead", ("path",), ""),
    "request_internal_identity": ("requestIdentity", ("userAgent", "uri"), "\0"),
    "request_path_confusion": ("requestPath", ("uri",), ""),
    "writeFile_script": ("beforeFileWrite", ("path",), ""),
    "xxe_protocol": ("beforeXmlEntity", ("name", "systemId"), " "),
}
# The same for the older agents, by the hooked method their events name: entry point and recorded detail.
OLDER_OPERANDS = {
    "ArchiveEntry.write": ("archiveWrite", "entry"),
    "FileInputStream.open": ("beforeFileRead", "path"),
    "RandomAccessFile.open": ("beforeFileRead", "path"),
    "UnixChannelFactory.open": ("beforeFileRead", "path"),
    "FileOutputStream.open": ("beforeFileWrite", "path"),
    "MultipartUpload.filename": ("beforeFileUpload", "filename"),
    "Runtime.exec(String)": ("runtimeExec", "command"),
    "ScriptEngine.eval": ("beforeExpressionEvaluation", "script"),
    "XMLEntityManager.setupCurrentEntity": ("beforeXmlEntity", "entity"),
    "URLClassLoader": ("onClassDefinitionSource", "codebase"),
    "RMIClassLoader": ("beforeRmiCodebaseLoader", "codebase"),
    "DriverManager.getConnection": ("beforeJdbcConnect", "jdbc_url"),
    "org.h2.jdbc.JdbcConnection.<init>": ("beforeJdbcConnect", "jdbc_url"),
}
# Loading classes from a remote URL: the loader, its entry point, and the only decision that names what was loaded.
CODEBASES = {
    "RMIClassLoader": ("beforeRmiCodebaseLoader", "rmi_codebase_loader_selection"),
    "URLClassLoader": ("onClassDefinitionSource", "url_class_definition"),
}
# Ordinary operands of each entry point, which the agent must let pass.
ORDINARY = {
    "archiveWrite": ["../report.csv -> /srv/orders/report.csv"],
    "beforeExpressionEvaluation": ["javascript\0quantity * price"],
    "beforeFileRead": ["/srv/orders/report.csv"],
    "beforeFileUpload": ["orders.csv"],
    "beforeFileWrite": ["/srv/orders/report.csv"],
    "beforeJdbcConnect": ["jdbc:h2:mem:orders"],
    "beforeRmiCodebaseLoader": ["RMIClassLoader file file:/srv/app/classes/"],
    "beforeXmlEntity": ["section relative.dtd"],
    "jndiRoute": ["InitialContext.lookup\0java:comp/env/jdbc/orders", "JndiLoginModule.lookup\0java:comp/env/directory"],
    "onClassDefinitionSource": ["URLClassLoader file file:/srv/app/classes/"],
    "requestIdentity": ["nacos-server\0/reports/health", "report-client/1.0\0/admin/reports"],
    "requestPath": ["/reports/weekly"],
    "runtimeExec": ["whoami"],
    "streamTypeName": ["java.util.ArrayList"],
}
# Details that say how the recorded request supplied the operand. The replay has a request of its own.
REQUEST_DETAILS = {"requestControlled", "input_field", "input_value"}


def older_source(hook, rule):
    """The entry point and detail that hold the operand of an older agent's block, or None."""
    if hook == "JndiLoginModule.lookup" and rule == "jaas_jndi_remote_provider":
        return "jndiRoute", "lookup"
    if hook in ("InitialContext.lookup", "InitialContext.lookupLink", "URLContext.lookup", "URLContext.lookupLink"):
        return ("jndiRoute", "lookup") if rule == "jndi_remote_lookup" else None
    if hook in ("ObjectInputStream.resolveClass", "ObjectInputStream.resolveProxyClass"):
        return ("streamTypeName", "class") if rule == "deserialization_gadget_class" else None
    if hook == "HttpServlet.service":
        return {"request_path_confusion": ("requestPath", "uri"),
                "request_internal_identity": ("requestIdentity", "request")}.get(rule)
    return OLDER_OPERANDS.get(hook)


def identity_arguments(value):
    """The writer used the trimmed, lowercase user-agent and the unmodified servlet URI."""
    try:
        units = len(value.encode("utf-16-le")) // 2
    except UnicodeEncodeError:
        return None
    if value.count(" uri=") != 1 or units > 1200:
        return None
    match = re.fullmatch(r"user-agent=([^\x00-\x1f\x7f]+) uri=(/[^\s?#\x00-\x1f\x7f]*)", value)
    if not match or match[1].strip() != match[1] or match[1].endswith(("...", "…")):
        return None
    return match[1] + "\0" + match[2]


START = re.compile(r"ohmyrasp-java(8|11|17|21)-agent-start")


def file_read_limit(value, basis):
    """The original namespace and request cannot be recovered from the policy target alone."""
    path = PurePosixPath(value)
    if basis in ("attachment_file_open", "resolved_request_file", "request_selected_hosts"):
        return "source evidence required", "recorded policy target only; original input and binding unavailable"
    if (basis == "normalized_read_location" or not path.is_absolute() or ".." in path.parts
            or path.root == "//" or PureWindowsPath(value).drive or os.name != "posix"):
        return "filesystem evidence required", "original path resolution, working directory or filesystem unavailable"
    if basis:
        return "source evidence required", "unrecognized file-read basis; a pathname cannot verify this decision"
    if path == PurePosixPath("/etc/hosts"):
        return "source evidence required", "opened path retained; request input and attachment source unavailable"
    return None


def process_evidence_limit(hook, rule, java, message, details):
    """Why an older agent's block of a process start cannot be repeated from its event, or None."""
    primitive = rule == "command_execution_exploit_primitive"
    if primitive:
        if hook == "Spring.initMethod":
            return "source evidence required", "parsed definition, selected method and process receiver require live observation"
        if details.get("decision_basis") == "bean_initialization" or message == f"Spring bean initialization reached a Java {java} process sink":
            return "source evidence required", "initialization frames cannot establish the XML origin or selected lifecycle receiver"
    if hook not in {"Runtime.exec(String)", "Runtime.exec(String[])", "ProcessBuilder.start",
                    "ProcessBuilder.startPipeline", "ProcessImpl.start"}:
        return None
    vector = hook != "Runtime.exec(String)"
    basis = details.get("decision_basis")
    if basis is not None and not isinstance(basis, str):
        return "decision evidence required", "invalid process decision basis"
    # The first of these agents identified the argument-only primitive through its message.
    # A reason emitted by a detector cannot reconstruct the original live caller.
    argument_only = basis == "command_arguments" or (
        basis is None and message == f"Suspicious command execution reached a Java {java} process sink")
    if rule == "command_execution_shell_meta" and (
            basis == "shell_arguments" or message == f"Suspicious shell metacharacter command reached a Java {java} shell command"):
        return "source evidence required", "legacy shell text does not establish request input at a program operator"
    if ((primitive and not argument_only) or basis in {"request_shell_syntax", "configuration_launcher", "scheduled_script"}
            or message == f"Scheduler script job reached a Java {java} shell script process sink"):
        reason = "original request or launch stack unavailable"
        if vector:
            reason += "; argument boundaries also unavailable"
        return "source evidence required", reason
    if vector:
        return "argument evidence required", "display text cannot establish argv boundaries or empty arguments"
    return None


# Blocks of the older agents whose events cannot establish the decision, by hooked method and rule.
UNREPEATABLE = {
    ("Hessian.SerializerFactory.getDeserializer", "deserialization_hessian_type"):
        ("source evidence required", "factory lookup alone cannot establish an object allocation"),
    ("Hessian.allocate", "deserialization_hessian_type"):
        ("source evidence required", "the recorded binary name omits the allocation operand and its class hierarchy"),
    ("OpenWire.createThrowable", "deserialization_protocol_class"):
        ("source evidence required",
         "recorded name alone cannot verify the original constructor and its declaring class hierarchy"),
    ("AppConfigurationEntry.<init>", "jaas_jndi_remote_provider"):
        ("source evidence required", "configuration declaration only; no login module routing operand recorded"),
    ("SparkRest.handleSubmit", "request_remote_job_submission"):
        ("authorization evidence required",
         "submission details alone cannot reproduce the deployment role and servlet decision"),
    ("RMWebServices.submitApplication", "request_remote_job_submission"):
        ("authorization evidence required",
         "submission details alone cannot reproduce the deployment role and servlet decision"),
    ("com.auth0.jwt.JWTVerifier.verify", "request_jwt_verification_failure"):
        ("source evidence required", "credential selection, verifier outcome and filter-chain handoff unavailable"),
    ("FilterChain.doFilter", "request_jwt_verification_failure"):
        ("source evidence required", "credential selection, verifier outcome and filter-chain handoff unavailable"),
}


def older_limit(hook, rule, java, message, details):
    """Why an older agent's block cannot be repeated from its event: (status, reason), or None."""
    basis = details.get("decision_basis")
    if (hook, rule) in UNREPEATABLE:
        return UNREPEATABLE[hook, rule]
    if (hook in {"FileSystem.list", "DirectoryStream.open", "SecureDirectoryStream.open"}
            and basis in ("selected_directory", "selected_directory_walk")):
        return ("source evidence required",
                "reported directory only; original input, walk and filesystem identity unavailable")
    limit = process_evidence_limit(hook, rule, java, message, details)
    if limit is not None:
        return limit
    if (hook in ("SQL.identifier", "MyBatis.BoundSql") and rule == "sql_identifier_injection"
            and set(details) == {"identifier"} and isinstance(details["identifier"], str)
            and re.fullmatch(r"source=\S+ parameter=\S+ reason=\S+ valueLength=\d+", details["identifier"])):
        if hook == "SQL.identifier":
            return "argument evidence required", "identifier reason and length recorded; original argument unavailable"
        return ("source evidence required",
                "order metadata recorded; raw substitution, offsets and JDBC handoff unavailable")
    if (hook == "JmxMBeanServer.invoke" and set(details) == {"invoke"}
            and rule in ("jmx_remote_config_source", "jmx_script_file_write")):
        return ("argument evidence required",
                "combined display text cannot establish resolved MBean dispatch or the original argument types")
    if (hook == "FileOutputStream.write" and rule == "file_generated_plot_script_command"
            and "path" in details and set(details) <= {"path", "decision_basis"}):
        return ("source evidence required",
                "stream-bound write recorded; original bytes unavailable" if basis == "plot_stream_write" else
                "target path only; original write bytes and their association with the stream are missing")
    if hook == "MultipartUpload.filename" and rule == "fileUpload_java_archive":
        return ("authorization evidence required",
                "submitted name alone cannot establish the original route policy and authorization")
    return None


def whole(value):
    """A recorded text that was neither withheld nor shortened."""
    return (isinstance(value, str) and value != "" and "[redacted]" not in value
            and not value.endswith(("...", "…")))


def older_case(row, hook, rule, java, message, details):
    """(entry point, operand) of an older agent's block, or None with the reason in the row."""
    def skip(status, reason=None):
        row["status"] = status
        if reason:
            row["evidence_limit"] = reason
    limit = older_limit(hook, rule, java, message, details)
    if limit is not None:
        return skip(*limit)
    source = older_source(hook, rule)
    if source is None:
        return skip("no offline adapter")
    method, field = source
    value, basis = details.get(field), row.get("historical_decision_basis")
    if not whole(value):
        return skip("argument unavailable")
    if method == "beforeExpressionEvaluation":
        return method, "javascript\0" + value
    if method == "beforeXmlEntity" and not all(value.partition(" ")):
        return skip("argument unavailable")
    if method == "beforeFileRead":
        limit = file_read_limit(value, basis)
        if limit is not None:
            return skip(*limit)
        if hook != "FileInputStream.open":
            return skip("argument evidence required",
                        "file API open mode or native flags and directory descriptor unavailable")
    if method == "jndiRoute":
        if basis is None or basis == "lookup_name_only":
            if hook == "JndiLoginModule.lookup":
                return skip("source evidence required", "login module routing basis missing")
            row["evidence_limit"] = "display name only; original Name components and JDK provider route unknown"
            row["name_only"] = True
        elif basis == ("provider_root_lookup" if hook.startswith("URLContext.") else "url_scheme_selection"):
            row["evidence_limit"] = "recorded routing operand only; provider response and network activity unknown"
        else:
            return skip("source evidence required", "unrecognized naming route basis")
        return method, hook + "\0" + value
    if method == "requestIdentity":
        value = identity_arguments(value)
        if value is None:
            return skip("argument unavailable")
        row["evidence_limit"] = "normalized header and URI classifier only; caller identity and authorization unknown"
    if method == "requestPath":
        # The event stored the original and the normalized URI in one abbreviated field.
        parts = value.split(" -> ")
        if len(parts) != 2 or not all(parts) or not parts[0].startswith("/") or "?" in parts[0]:
            return skip("argument unavailable")
        names = [unquote(part).rpartition("/")[2].lower() for part in parts]
        if names[0] != names[1]:
            return skip("argument unavailable", "the query string named the file and was not recorded")
        row["evidence_limit"] = "URI classifier only; original servlet dispatch and authorization unknown"
        value = parts[0]
    if method == "archiveWrite":
        if basis == "archive_descriptor_open":
            return skip("filesystem evidence required",
                        "resolved target recorded; original directory descriptor and relative operand unavailable")
        paths = value.split(" -> ")
        if len(paths) != 2 or not all(whole(p) for p in paths):
            return skip("argument unavailable")
        row["evidence_limit"] = "recorded path pair only; extraction root and filesystem unknown"
    if hook in CODEBASES:
        if basis != CODEBASES[hook][1]:
            return skip("source evidence required",
                        "configuration or annotation cannot establish loader selection or a class definition")
        if len(value.split(" ", 2)) != 3 or not value.startswith(hook + " ") or value.endswith(" "):
            return skip("argument unavailable")
    return method, value


def present_case(row, rule, details):
    """(entry point, operand) of a block in the present event shape, or None with the reason in the row."""
    if rule.startswith("command_"):
        row.update(status="argument evidence required",
                   evidence_limit="display text cannot establish argv boundaries or empty arguments")
        return None
    basis = row.get("historical_decision_basis")
    if rule == "classloader_remote" and details.get("mechanism") in CODEBASES:
        method, expected = CODEBASES[details["mechanism"]]
        fields, joint = ("mechanism", "scheme", "url"), " "
        if basis != expected:
            row.update(status="source evidence required",
                       evidence_limit="configuration or annotation cannot establish loader selection or a class definition")
            return None
    elif rule in OPERANDS:
        method, fields, joint = OPERANDS[rule]
    else:
        row["status"] = "no offline adapter"
        return None
    if not all(whole(details.get(field)) for field in fields):
        row["status"] = "argument unavailable"
        return None
    value = joint.join(details[field] for field in fields)
    if method == "beforeFileRead":
        limit = file_read_limit(value, basis)
        if limit is not None:
            row["status"], row["evidence_limit"] = limit
            return None
    if rule == "archive_traversal" and basis is not None:
        row.update(status="filesystem evidence required",
                   evidence_limit="resolved target recorded; original directory descriptor and relative operand unavailable")
        return None
    row["_details"] = {key: text for key, text in details.items() if key not in REQUEST_DETAILS}
    return method, value


def collect(logs):
    rows = []
    cases = []
    issues = []
    corpus_hash = hashlib.sha256()
    files = sorted(logs.glob("vulhub-*/**/events.jsonl"))
    for path in files:
        source = path.relative_to(logs).as_posix()
        java = None
        file_hash = hashlib.sha256()
        with path.open("rb") as stream:
            for number, line in enumerate(stream, 1):
                file_hash.update(line)
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                except ValueError:
                    event = None
                if not isinstance(event, dict):
                    issues.append({"file": source, "line": number, "reason": "invalid record"})
                    continue
                event_name = event.get("event")
                if isinstance(event_name, str) and event_name.endswith("-agent-start"):
                    match = START.fullmatch(event_name)
                    java = match[1] if match else None
                if event.get("action") != "block":
                    continue
                hook, algorithm = event.get("hook"), event.get("algorithm")
                row = {"file": source, "line": number, "agent": java and f"java{java}", "hook": hook, "algorithm": algorithm}
                rows.append(row)
                if not isinstance(hook, str) or not isinstance(algorithm, str):
                    row["status"] = "invalid event"
                    issues.append({"file": source, "line": number, "reason": "missing decision identity"})
                    continue
                prefix = re.match(r"java(\d+)_", algorithm)
                if not java or (prefix and prefix[1] != java):
                    row["status"] = "unknown or inconsistent agent"
                    continue
                details = event.get("details") if isinstance(event.get("details"), dict) else {}
                if isinstance(details.get("decision_basis"), str):
                    row["historical_decision_basis"] = details["decision_basis"]
                if java == evidence_probe.PRESENT:
                    case = present_case(row, algorithm, details)
                else:
                    case = older_case(row, hook, algorithm[prefix.end():] if prefix else algorithm, java,
                                      event.get("message"), details)
                if case is None:
                    continue
                if case[0] == "streamTypeName":
                    row["name_only"] = True
                    row["evidence_limit"] = "name policy only; resolved Class, hierarchy and nested values are unavailable"
                cases.append((row, *case))
        corpus_hash.update(source.encode() + b"\0" + file_hash.digest())
    if not files:
        issues.append({"reason": "no Vulhub event files"})
    return files, rows, cases, issues, corpus_hash.hexdigest()


def replay(java, jar, cases, controls):
    """Run every case through the agent in one JVM, together with ordinary operands of the same entry points."""
    for method in sorted({method for _, method, _ in cases}):
        for sample in ORDINARY[method]:
            control = {"probe": method}
            controls.append(control)
            cases.append((control, method, sample))
    answers = evidence_probe.replay(java, jar, [(method, value) for _, method, value in cases])
    for (row, _, _), (blocked, findings) in zip(cases, answers, strict=True):
        record_probe_result(row, blocked, findings)


def record_probe_result(row, blocked, findings):
    decisions = [(e.get("algorithm"), e.get("action")) for e in findings]
    recorded = row.pop("_details", None)
    if "algorithm" not in row:
        ok = not blocked and not findings
    elif row.pop("name_only", False):
        row["status"] = "name policy matched" if blocked else "name policy mismatch"
        return
    elif recorded is None:
        ok = blocked
        row["observed"] = decisions
    else:
        ok = blocked and decisions == [(row["algorithm"], "block")]
        if ok:
            details = findings[0].get("details") or {}
            changed = sorted(key for key in recorded if details.get(key) != recorded[key])
            if changed:
                row["changed_details"] = changed
                ok = False
    row["status"] = "matched" if ok else "mismatch"
    if not ok:
        row.update(blocked=blocked, observed=decisions)


def changed_decisions(previous, current):
    if previous.get("corpus_sha256") != current["corpus_sha256"] or previous.get("issues"):
        raise ValueError("comparison requires a valid reference report over the same event files")
    def index(report):
        return {(row["file"], row["line"]): row for row in report["historical_blocks"]}
    before, after = index(previous), index(current)
    if before.keys() != after.keys():
        raise ValueError("comparison reports contain different historical records")
    def outcome(row):
        observed = row.get("observed")
        return (row["status"], row.get("blocked"), observed and [list(decision) for decision in observed],
                row.get("changed_details"))
    changes = []
    for key, row in after.items():
        prior = before[key]
        if outcome(prior) == outcome(row):
            continue
        tested = {"matched", "mismatch"}
        name_only = {"name policy matched", "name policy mismatch"}
        outcomes = {prior["status"], row["status"]}
        kind = "evidence availability"
        if outcomes <= tested:
            kind = "detector outcome"
        elif outcomes <= name_only:
            kind = "name policy"
        changes.append({"file": key[0], "line": key[1], "before": prior["status"], "after": row["status"],
                        "kind": kind})
    return changes


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--logs-dir", type=Path, default=ROOT / "logs")
    p.add_argument("--agent-jar", type=Path, default=ROOT / "agents/all/build/libs/ohmyrasp-agent-all.jar")
    p.add_argument("--report", type=Path, required=True)
    p.add_argument("--compare-report", type=Path, help="Compare decisions to a prior report over identical logs")
    p.add_argument("--require-complete", action="store_true",
                   help="Fail if any historical block is unresolved or differs, including in comparison mode.")
    args = p.parse_args()
    if args.compare_report and args.compare_report.resolve() == args.report.resolve():
        p.error("write the candidate report to a different file from the reference report")
    files, rows, cases, issues, digest = collect(args.logs_dir)
    jdk = Path(os.environ["JAVA_HOME"]) / "bin" if os.environ.get("JAVA_HOME") else None
    controls = []
    java = jdk / "java" if jdk else "java"
    if cases:
        replay(java, args.agent_jar.resolve(), cases, controls)
    counts = Counter(row["status"] for row in rows)
    version = subprocess.run([java, "-version"], text=True, capture_output=True, check=True)
    report = dict(files=len(files), corpus_sha256=digest, historical_blocks=rows,
                  jar_sha256=hashlib.sha256(args.agent_jar.read_bytes()).hexdigest(),
                  probe_jvm=(version.stderr or version.stdout).splitlines()[0], benign_controls=controls, issues=issues)
    replayed = counts["matched"] + counts["mismatch"]
    unresolved = len(rows) - replayed
    report["replay_summary"] = {"replayed": replayed, "matched": counts["matched"],
                                "different": counts["mismatch"], "unresolved": unresolved,
                                "name_policy_matched": counts["name policy matched"],
                                "name_policy_different": counts["name policy mismatch"]}
    different = bool(counts["mismatch"] or counts["name policy mismatch"])
    if args.compare_report:
        changes = changed_decisions(json.loads(args.compare_report.read_text()), report)
        report["changes_from_reference"] = changes
        different = bool(changes)
        print(f"{len(changes)} changed historical records relative to the reference report: "
              f"{dict(Counter(change['kind'] for change in changes))}")
    args.report.write_text(json.dumps(report, indent=2) + "\n")
    print(f"{len(files)} event files, {len(rows)} historical blocks: {dict(counts)}")
    print(f"{replayed} replayed, {unresolved} unresolved. A full historical comparison requires every block to match.")
    if counts["name policy matched"] or counts["name policy mismatch"]:
        print(f"Unresolved records with a name-only check: {counts['name policy matched']} agree, "
              f"{counts['name policy mismatch']} differ.")
    print(f"Benign controls: {dict(Counter(row['status'] for row in controls))}")
    if issues or not cases:
        return 2
    incomplete = args.require_complete and (unresolved != 0 or counts["mismatch"] != 0)
    return int(different or incomplete or any(row["status"] != "matched" for row in controls))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Offline decision check failed: {exc}", file=sys.stderr)
        sys.exit(2)

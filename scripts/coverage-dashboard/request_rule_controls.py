"""Independent packaged request-rule assertions for records that stop at application setup."""
from collections import Counter
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from cohort_audit import digest, evidence
from coverage_data import valid_sha

HERE = Path(__file__).resolve().parent
TESTS = HERE.parents[1] / "java-agent/agents/java21/src/test/java/io/ohmyrasp/agent/detect"
DRIVER = HERE / "RequestRuleControls.java"
EXPRESSION = "RequestExpressionDetectorTest"
ENGINE = "RequestDetectorEngineTest"
SOURCES = [TESTS / (name + ".java") for name in (EXPRESSION, ENGINE, "DetectorTestSupport")]
# Trust the explicitly reviewed JUnit libraries, never executable names or bytecode supplied by an event record.
LIBRARIES = {
    "apiguardian-api": "b509448ac506d607319f182537f0b35d71007582ec741832a1f111e5b5b70b38",
    "junit-jupiter-api": "555d6cf20fa1710884dd01b86cc5785397ba73e21ada2d4b784f5f1a14dcafc4",
    "junit-jupiter-engine": "414559e78bbfa3bdb2eab009ac3ab1e22369ac31117c270a0bd666da115c5c6c",
    "junit-platform-commons": "a4774ae923c109544034aeae7c762cf017fbcdd1342403ba90e0921984b608c3",
    "junit-platform-engine": "21ad7ad3a35beda16387979317be1833a72a71d812f9a66ee4b9a7bafb56334c",
    "junit-platform-launcher": "1dec64b1fc0b7c47a11302aa5b4d37d8160c041b396e27067709ce775601a7b6",
    "opentest4j": "48e2df636cab6563ced64dcdff8abb2355627cb236ef0bf37598682ddf742f1b",
}
CONFLUENCE = "advisory/confluence/setup-boundaries.sh"
JIRA = "advisory/jira/11581-setup-boundary-java8.sh"

# These methods construct RequestContext objects and check DetectorEngine results in memory.
# An assertion about a rule is not an observation of the corresponding application, Java version or CVE.
CONTROLS = {
    CONFLUENCE: {
        "request_template_source": (
            (EXPRESSION, "detectsTemplateSourceSensitiveFileInJsonBody"),
            (EXPRESSION, "detectsRemoteTemplateSourceInJsonBody"),
            (EXPRESSION, "ignoresBenignMacroPreviewMediaUrlAndTemplateName"),
        ),
        "request_expression_parameter": (
            (EXPRESSION, "detectsConfluenceWebworkUnicodeQueryStringExpressionParameter"),
            (EXPRESSION, "detectsConfluenceDelegatedOgnlExpressionParameter"),
            (EXPRESSION, "ignoresBenignDelegatedOgnlExpressionParameter"),
        ),
        "request_expression_path": (
            (EXPRESSION, "detectsRequestExpressionPath"),
            (EXPRESSION, "ignoresBenignExpressionPath"),
        ),
        "request_setup_state_reset": (
            (ENGINE, "detectsConfluenceSetupCompletionStateReset"),
            (ENGINE, "detectsBracketedSetupCompletionStateReset"),
            (ENGINE, "ignoresSetupCompletionWhenNotReset"),
            (ENGINE, "ignoresOrdinaryNestedSetupCompleteState"),
        ),
    },
    JIRA: {
        "request_template_parameter": (
            (EXPRESSION, "detectsJiraContactAdministratorVelocityTemplateParameter"),
            (EXPRESSION, "ignoresBenignTemplateParameter"),
            (ENGINE, "ignoresRuntimeWordsInPlainContactMessage"),
        ),
    },
}


def selection(cases, rule=None):
    return {cls + "#" + name: (case, family, "positive" if name.startswith("detects") else "benign")
            for case, families in CONTROLS.items() if case in cases
            for family, methods in families.items() if rule is None or family == rule
            for cls, name in methods}


def profile(fixture):
    markers = {}
    for name in CONTROLS:
        case = fixture["cases"][name]
        runner = case["historical_runner"]
        if (case["observations"] or case["status"] != "passed" or runner["setup_output_verified"] is not True
                or not valid_sha(runner["jar_sha256"])):
            raise ValueError("Missing verified setup boundary for " + name)
        markers[name] = runner["fingerprint"]
    return dict(schema=1, engine="primary", setup=markers, libraries=LIBRARIES,
                sources={path.name: digest(path.read_bytes()) for path in SOURCES},
                assertions={k: list(v) for k, v in selection(markers).items()})


def run(java, jar, store, selected):
    executable = Path(shutil.which(java) or java).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="request-rule-controls-") as tmp:
        root = Path(tmp)
        classes = root / "classes"
        classes.mkdir()
        libs = []
        for label, checksum in LIBRARIES.items():
            data = evidence.object_path(store, checksum).read_bytes()
            if digest(data) != checksum:
                raise ValueError("Incorrect JUnit library: " + label)
            path = root / (label + ".jar")
            path.write_bytes(data)
            libs.append(str(path))
        cp = os.pathsep.join([str(jar), *libs])
        compile_result = subprocess.run([executable.with_name("javac"), "-proc:none", "--release", "21",
                                         "-encoding", "UTF-8", "-d", classes, "-cp", cp, *SOURCES, DRIVER],
                                        capture_output=True, timeout=12)
        if compile_result.returncode:
            raise ValueError("Request controls are incompatible with this JAR or JDK")
        process = subprocess.run([executable, "-Xmx256m", "-cp", str(classes) + os.pathsep + cp,
                                  "RequestRuleControls", jar, classes, *sorted(selected)],
                                 cwd=root, capture_output=True, text=True, timeout=10)
        if process.returncode:
            raise ValueError("Incomplete packaged request controls")
        return process.stdout.splitlines()


def summarize(selected, lines):
    outcomes = {}
    for line in lines:
        key, status = line.split("\t")
        if key not in selected or key in outcomes or status not in {"SUCCESSFUL", "FAILED"}:
            raise ValueError("Unexpected request rule test result")
        outcomes[key] = status
    if outcomes.keys() != selected.keys():
        raise ValueError("Incomplete request rule test result")
    results = {}
    for key, (case, family, role) in selected.items():
        row = results.setdefault(case, dict(rules={}, failed=[]))
        row["rules"].setdefault(family, Counter())[role] += 1
        if outcomes[key] != "SUCCESSFUL":
            row["failed"].append(key)
    return results


def replay(java, jar, store, fixture, cases, rule):
    selected = selection(cases, rule)
    if "request_controls" not in fixture or not selected:
        return {}
    if fixture["request_controls"] != profile(fixture):
        raise ValueError("Request test sources or selection changed, prepare a new pack")
    return summarize(selected, run(java, jar, store, selected))

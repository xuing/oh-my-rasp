package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.detect.CodeExecutionDetector;
import io.ohmyrasp.agent.detect.ProcessDetector;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.process.PosixShellCommand;
import io.ohmyrasp.agent.process.ProcessLaunch;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.rules.general.BuildActivity;
import io.ohmyrasp.agent.rules.product.spring.SpringProcessInit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Process-launch and OS-command hook internals delegated from {@link OhMyRaspHooks}.
 */
final class ProcessHooks {
  private static final int ORD_COMMAND_SPRING_REMOTE_INIT =
      RuleIds.ordinalOf("command_spring_remote_init");
  private static final int ORD_COMMAND_COMMON = RuleIds.ordinalOf("command_common");

  private ProcessHooks() {}

  static void beforeSpringProcessStart(ProcessBuilder builder) {
    if (HookEmission.detectionDisabled()) return;
    long started = System.nanoTime();
    if (!SpringProcessInit.selects(builder)) {
      HookEmission.recordRuleTiming(ORD_COMMAND_SPRING_REMOTE_INIT, false, started);
      return;
    }
    HookEmission.emitTimed(Optional.of(Detection.log("command", "command_spring_remote_init", 95,
        "Spring dispatched an HTTP-defined initializer to ProcessBuilder.start", OhMyRaspHooks.currentRequest(),
        Map.of("decision_basis", "remote_bean_init_dispatch", "method", "ProcessBuilder.start"))),
        ORD_COMMAND_SPRING_REMOTE_INIT, started);
  }

  static void beforeProcessEnv(Map<?, ?> environment) {
    if (environment == null || environment.isEmpty() || HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      for (Map.Entry<?, ?> entry : environment.entrySet()) {
        if (!(entry.getKey() instanceof String key) || !(entry.getValue() instanceof String value)) {
          continue;
        }
        if (value.isBlank() || !ProcessDetector.isWebshellEnvName(key)) {
          continue;
        }
        String inherited = System.getenv(key);
        if (inherited == null) {
          inherited = System.getenv(key.toUpperCase(Locale.ROOT));
        }
        if (value.equals(inherited)) {
          continue;
        }
        HookEmission.emitTimed(
            ProcessDetector.detectWebshellLdPreload(key, value, OhMyRaspHooks.currentRequest()),
            ORD_COMMAND_COMMON,
            started);
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable failure) {
      HookEmission.quiet("beforeProcessEnv", failure);
    }
  }

  private static Optional<Detection> detectProcessFinding(
      List<String> argv, RequestContext request, List<String> stackClassNames) {
    var policy = HookEmission.policy();
    var finding = ProcessDetector.detectCommand(
        argv, request, stackClassNames, policy.selectsAlgorithm("command_reflect"));
    if (finding.isPresent() && "script_runtime".equals(finding.get().algorithm())
        && "script_evaluation".equals(finding.get().details().get("decision_basis"))
        && HookEmission.defaultBackground(request) && BuildActivity.gitMetadata(argv, stackClassNames)) {
      return Optional.empty();
    }
    if (finding.isEmpty() && request.active()) {
      finding = CodeExecutionDetector.detectWebshellCallableDispatch(
          "process", stackClassNames, request, policy.selectsAlgorithm("webshell_callable"));
    }
    if (finding.isEmpty() && request.active()) {
      finding = ProcessDetector.detectWebshellCommandFromHook(
          argv, stackClassNames, request, policy.selectsAlgorithm("webshell_command"));
    }
    return finding;
  }

  static void beforeProcessLaunch(String[] argv) {
    if (HookEmission.detectionDisabled()) return;
    long started = System.nanoTime();
    try {
      RequestContext request = OhMyRaspHooks.currentRequest();
      var finding = detectProcessFinding(Arrays.asList(argv), request, HookSupport.stackTraceClassNames());
      if (finding.isEmpty()) {
        HookEmission.recordRuleTiming(ORD_COMMAND_COMMON, false, started);
        if (SemanticHooks.isActive()) {
          SemanticHooks.probeCommand("ProcessImpl.start", String.join(" ", argv), request);
        }
        return;
      }
      String api = ProcessLaunch.api();
      if (api == null) {
        HookEmission.recordRuleTiming(ORD_COMMAND_COMMON, false, started);
        return;
      }
      Detection event = finding.get();
      var details = new LinkedHashMap<>(event.details());
      details.put("process_operation", "ProcessImpl.start");
      details.put("argument_count", Integer.toString(argv.length));
      details.put("process_api", api);
      HookEmission.emitTimed(Optional.of(new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(),
          event.confidence(), event.message(), event.request(), details)), ORD_COMMAND_COMMON, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable failure) {
      HookEmission.quiet("beforeProcessLaunch", failure);
    }
  }

  static void beforeProcessBuilderStart(ProcessBuilder processBuilder) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    beforeProcessBuilderStart(processBuilder, HookSupport.stackTraceClassNames());
  }

  static void beforeProcessBuilderStart(ProcessBuilder processBuilder, List<String> stackClassNames) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      RequestContext request = OhMyRaspHooks.currentRequest();
      var finding = detectProcessFinding(processBuilder.command(), request, stackClassNames);
      HookEmission.emitTimed(finding, ORD_COMMAND_COMMON, started);
      if (finding.isEmpty() && SemanticHooks.isActive()) {
        SemanticHooks.probeCommand(
            "ProcessBuilder.start", String.join(" ", processBuilder.command()), request);
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeProcessBuilderStart", throwable);
    }
  }

  static void beforeRuntimeExecString(String command) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      RequestContext request = OhMyRaspHooks.currentRequest();
      List<String> items = List.of(PosixShellCommand.runtimeArguments(command));
      var finding = detectProcessFinding(items, request, HookSupport.stackTraceClassNames());
      HookEmission.emitTimed(finding, ORD_COMMAND_COMMON, started);
      if (finding.isEmpty() && SemanticHooks.isActive()) {
        SemanticHooks.probeCommand("Runtime.exec", command, request);
      }
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeRuntimeExecString", throwable);
    }
  }

  static void beforeRuntimeExecArray(String[] command) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      var items = new ArrayList<String>();
      if (command != null) {
        Collections.addAll(items, command);
      }
      HookEmission.emitTimed(
          detectProcessFinding(items, OhMyRaspHooks.currentRequest(), HookSupport.stackTraceClassNames()),
          ORD_COMMAND_COMMON, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeRuntimeExecArray", throwable);
    }
  }

  static void beforeWebshellCommand(String command) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(ProcessDetector.detectWebshellCommand(List.of(command), OhMyRaspHooks.currentRequest()),
          ORD_COMMAND_COMMON, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeWebshellCommand", throwable);
    }
  }

  static void beforeWebshellLdPreload(String name, String value) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(ProcessDetector.detectWebshellLdPreload(name, value, OhMyRaspHooks.currentRequest()),
          ORD_COMMAND_COMMON, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeWebshellLdPreload", throwable);
    }
  }
}

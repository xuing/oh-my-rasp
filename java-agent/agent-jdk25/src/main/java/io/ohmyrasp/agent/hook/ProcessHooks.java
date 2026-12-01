package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.detect.ProcessDetector;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.process.PosixShellCommand;
import io.ohmyrasp.agent.process.ProcessLaunch;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.rules.product.spring.SpringProcessInit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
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

  static void beforeProcessLaunch(String[] argv) {
    if (HookEmission.detectionDisabled()) return;
    long started = System.nanoTime();
    try {
      var finding = ProcessDetector.detectCommand(Arrays.asList(argv), OhMyRaspHooks.currentRequest(),
          HookSupport.stackTraceClassNames(), HookEmission.policy().selectsAlgorithm("command_reflect"));
      if (finding.isEmpty()) {
        HookEmission.recordRuleTiming(ORD_COMMAND_COMMON, false, started);
        if (SemanticHooks.isActive()) {
          SemanticHooks.probeCommand("ProcessImpl.start", String.join(" ", argv), OhMyRaspHooks.currentRequest());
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

  static void beforeProcessBuilderStart(ProcessBuilder processBuilder, List<String> stackClassNames) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      var finding = ProcessDetector.detectCommand(processBuilder.command(), OhMyRaspHooks.currentRequest(),
          stackClassNames, HookEmission.policy().selectsAlgorithm("command_reflect"));
      HookEmission.emitTimed(finding, ORD_COMMAND_COMMON, started);
      if (finding.isEmpty() && SemanticHooks.isActive()) {
        SemanticHooks.probeCommand(
            "ProcessBuilder.start", String.join(" ", processBuilder.command()), OhMyRaspHooks.currentRequest());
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
      List<String> items = List.of(PosixShellCommand.runtimeArguments(command));
      var finding = ProcessDetector.detectCommand(items, OhMyRaspHooks.currentRequest(),
          HookSupport.stackTraceClassNames(), HookEmission.policy().selectsAlgorithm("command_reflect"));
      HookEmission.emitTimed(finding, ORD_COMMAND_COMMON, started);
      if (finding.isEmpty() && SemanticHooks.isActive()) {
        SemanticHooks.probeCommand("Runtime.exec", command, OhMyRaspHooks.currentRequest());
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
      HookEmission.emitTimed(ProcessDetector.detectCommand(items, OhMyRaspHooks.currentRequest(),
          HookSupport.stackTraceClassNames(), HookEmission.policy().selectsAlgorithm("command_reflect")),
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

package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.detect.ProcessDetector;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.process.PosixShellCommand;
import io.ohmyrasp.agent.process.ProcessLaunch;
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
  private ProcessHooks() {}

  static void beforeSpringProcessStart(ProcessBuilder builder) {
    if (HookEmission.detectionDisabled() || !SpringProcessInit.selects(builder)) return;
    HookEmission.emit(Optional.of(Detection.log("command", "command_spring_remote_init", 95,
        "Spring dispatched an HTTP-defined initializer to ProcessBuilder.start", OhMyRaspHooks.currentRequest(),
        Map.of("decision_basis", "remote_bean_init_dispatch", "method", "ProcessBuilder.start"))));
  }

  static void beforeProcessLaunch(String[] argv) {
    if (HookEmission.detectionDisabled()) return;
    try {
      var finding = ProcessDetector.detectCommand(Arrays.asList(argv), OhMyRaspHooks.currentRequest(),
          HookSupport.stackTraceClassNames(), HookEmission.policy().selectsAlgorithm("command_reflect"));
      if (finding.isEmpty()) return;
      String api = ProcessLaunch.api();
      if (api == null) return;
      Detection event = finding.get();
      var details = new LinkedHashMap<>(event.details());
      details.put("process_operation", "ProcessImpl.start");
      details.put("argument_count", Integer.toString(argv.length));
      details.put("process_api", api);
      HookEmission.emit(Optional.of(new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(),
          event.confidence(), event.message(), event.request(), details)));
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
    try {
      HookEmission.emit(ProcessDetector.detectCommand(processBuilder.command(), OhMyRaspHooks.currentRequest(),
          stackClassNames, HookEmission.policy().selectsAlgorithm("command_reflect")));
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
    try {
      List<String> items = List.of(PosixShellCommand.runtimeArguments(command));
      HookEmission.emit(ProcessDetector.detectCommand(items, OhMyRaspHooks.currentRequest(),
          HookSupport.stackTraceClassNames(), HookEmission.policy().selectsAlgorithm("command_reflect")));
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
    try {
      var items = new ArrayList<String>();
      if (command != null) {
        Collections.addAll(items, command);
      }
      HookEmission.emit(ProcessDetector.detectCommand(items, OhMyRaspHooks.currentRequest(),
          HookSupport.stackTraceClassNames(), HookEmission.policy().selectsAlgorithm("command_reflect")));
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
    try {
      HookEmission.emit(ProcessDetector.detectWebshellCommand(List.of(command), OhMyRaspHooks.currentRequest()));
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
    try {
      HookEmission.emit(ProcessDetector.detectWebshellLdPreload(name, value, OhMyRaspHooks.currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeWebshellLdPreload", throwable);
    }
  }
}

package io.ohmyrasp.agent.decision;

import io.ohmyrasp.agent.rules.OutsideRequest;

/** Optional reporting context. Never used to enable, suppress or enforce a rule. */
public final class BackgroundObservation {
  private BackgroundObservation() {}

  public static boolean eligible(ControlSnapshot control, boolean request, String action,
      String algorithm, String basis, String operand, int argc) {
    if (request || !"log".equals(action) || control == null || !control.detectionEnabled() || control.rawPolicyJson != null
        || !control.algorithms.isEmpty() || control.decisionModel.enabled || control.declarativeRules.isActive()) {
      return false;
    }
    String family = OutsideRequest.family(algorithm);
    if (OutsideRequest.scope(family, basis) != OutsideRequest.REQUEST_ONLY) return false;
    if ("writeFile_script".equals(family) || "file_script_write".equals(family)) {
      return "deployment_artifact".equals(basis) || "source_webroot".equals(basis);
    }
    if ("java_compile_runtime".equals(family) || "java_compile_runtime_execution".equals(family)) {
      return basis == null;
    }
    if (operand == null) return false;
    if ("local_entity".equals(basis) && ("xxe_protocol".equals(family) || "xxe_external_entity_protocol".equals(family))) {
      // Backports record the entity name and the system ID together.
      String id = "xxe_protocol".equals(family) ? operand : operand.substring(operand.indexOf(' ') + 1);
      return id.startsWith("file:/") && !id.startsWith("file://") && id.indexOf('%') < 0
          && id.indexOf('?') < 0 && id.indexOf('#') < 0 && id.indexOf('\\') < 0 && !id.contains("/../")
          && (id.endsWith(".dtd") || id.endsWith(".xsd"));
    }
    if ("jmx_connector_lookup".equals(basis) && ("jndi_remote_lookup".equals(family) || "jndi_disable_all".equals(family))) {
      return io.ohmyrasp.agent.naming.LookupRoute.isLocalJmxRegistry(operand);
    }
    if ("script_evaluation".equals(basis) && ("command_execution_exploit_primitive".equals(family)
        || "script_runtime".equals(family))) {
      String cmd = operand.startsWith("/usr/bin/") ? operand.substring(9) : operand;
      return (argc == 2 && "git --version".equals(cmd))
          || (argc == 3 && "git branch --show-current".equals(cmd))
          || (argc == 6 && "git config --system --show-origin --list -z".equals(cmd));
    }
    return false;
  }
}

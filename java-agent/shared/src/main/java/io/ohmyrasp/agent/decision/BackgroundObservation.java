package io.ohmyrasp.agent.decision;

import io.ohmyrasp.agent.rules.OutsideRequest;

/** Optional reporting context. Never used to enable, suppress or enforce a rule. */
public final class BackgroundObservation {
  private BackgroundObservation() {}

  /** Whether a finding, which the caller knows was made outside a request, has a shape builds and servers produce. */
  public static boolean eligible(ControlSnapshot control, String action,
      String algorithm, String basis, String operand, int argc) {
    if (!"log".equals(action) || control == null || !control.usesDefaultRules()) {
      return false;
    }
    if (OutsideRequest.scope(algorithm, basis) != OutsideRequest.REQUEST_ONLY) return false;
    if ("writeFile_script".equals(algorithm)) {
      return "deployment_artifact".equals(basis) || "source_webroot".equals(basis);
    }
    if ("java_compile_runtime".equals(algorithm)) {
      return basis == null;
    }
    if (operand == null) return false;
    if ("local_entity".equals(basis) && "xxe_protocol".equals(algorithm)) {
      return operand.startsWith("file:/") && !operand.startsWith("file://") && operand.indexOf('%') < 0
          && operand.indexOf('?') < 0 && operand.indexOf('#') < 0 && operand.indexOf('\\') < 0
          && !operand.contains("/../") && (operand.endsWith(".dtd") || operand.endsWith(".xsd"));
    }
    if ("jmx_connector_lookup".equals(basis) && "jndi_disable_all".equals(algorithm)) {
      return io.ohmyrasp.agent.naming.LookupRoute.isLocalJmxRegistry(operand);
    }
    if ("script_evaluation".equals(basis) && "script_runtime".equals(algorithm)) {
      String cmd = operand.startsWith("/usr/bin/") ? operand.substring(9) : operand;
      return (argc == 2 && "git --version".equals(cmd))
          || (argc == 3 && "git branch --show-current".equals(cmd))
          || (argc == 6 && "git config --system --show-origin --list -z".equals(cmd));
    }
    return false;
  }
}

package io.ohmyrasp.agent.rules;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Whether a finding blocks when nothing ties it to a request.
 *
 * <p>A finding has a request when the thread serves one, or when the operation carries the request that started it onto
 * another thread. Such a finding blocks wherever it is made. Without a request there are two kinds. Some findings are an
 * attack by themselves, and those block. For the others the operator decides with the setting {@code outside_request}. It is
 * the member {@value #CONTROL_KEY} of the control document, {@code config.hardening.outside_request} of a policy, and at
 * the start the agent argument {@value #CONTROL_KEY}, the system property {@value #PROPERTY}, the environment variable
 * {@value #ENVIRONMENT} or the same name in {@code META-INF/ohmyrasp-shirudo.properties}.
 */
public final class OutsideRequest {
  /** The member of the control document, the policy's hardening section, the agent argument and the baked property. */
  public static final String CONTROL_KEY = "outside_request";
  /** The system property. */
  public static final String PROPERTY = "ohmyrasp.outside_request";
  /** The environment variable. */
  public static final String ENVIRONMENT = "OHMYRASP_OUTSIDE_REQUEST";
  /** Without a setting such a finding blocks. */
  public static final boolean DEFAULT_BLOCKS = true;

  /** Follows the setting. */
  public static final int CONTEXT = 0;
  /** Blocks whatever the setting says. */
  public static final int INTRINSIC = 1;
  /** Never blocks, with a request or without, unless a policy names the rule and says so. */
  public static final int ALERT_ONLY = 2;

  /** Rules whose every finding is an attack, whoever asked. */
  private static final List<String> INTRINSIC_RULES = Arrays.asList(
      "known_attack", "create_type", "base64_avx512_tail_underflow", "request_jwt_verification_failure");

  /** Rules whose findings are worth knowing, and never enough to stop anything. */
  private static final List<String> ALERT_ONLY_RULES = Arrays.asList("request_default_credential");

  private OutsideRequest() {}

  /** {@link #CONTEXT}, {@link #INTRINSIC} or {@link #ALERT_ONLY}. */
  public static int scope(String rule) {
    return ALERT_ONLY_RULES.contains(rule) ? ALERT_ONLY : INTRINSIC_RULES.contains(rule) ? INTRINSIC : CONTEXT;
  }

  /** Whether a finding of a rule in {@code scope} may block on its own. */
  public static boolean mayBlock(int scope, boolean hasRequest, boolean outsideRequestBlocks) {
    return scope != ALERT_ONLY && (hasRequest || scope == INTRINSIC || outsideRequestBlocks);
  }

  /**
   * {@code TRUE} for {@code block}, {@code FALSE} for {@code log}, null for anything else. Letter case is ignored,
   * and so are characters up to U+0020 around the word, as for {@code mode}.
   */
  public static Boolean parse(String token) {
    if (token == null) {
      return null;
    }
    String value = token.trim().toLowerCase(Locale.ROOT);
    if (value.equals("block")) {
      return Boolean.TRUE;
    }
    if (value.equals("log")) {
      return Boolean.FALSE;
    }
    return null;
  }
}

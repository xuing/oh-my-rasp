package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.http.ServletSubmitRole;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.rules.product.spark.SparkSubmitRole;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Rules about one product, one published secret or one kind of client. The program does with these requests exactly what
 * it is made for, so nothing that it does can show that somebody is misusing it. Whatever can be told from an operation
 * does not belong here.
 */
final class NamedRules {
  /** Nacos lets in whoever calls itself its server (CVE-2021-29441). */
  private static final String NACOS_SERVER = "nacos-server";
  private static final Pattern NACOS_CONTROL =
      Pattern.compile("(?i)(?:^|/)(?:auth|admin|user|users|role|roles|permission|permissions|ops|manage|management|console)(?:/|$)");
  /** The one thing that its servers ask each other for. */
  private static final String NACOS_REMOVAL = "/nacos/v1/cs/ops/data/removal";

  /** Secrets that everybody can read in the source of a product, which signs its tokens with them (HugeGraph, CVE-2024-43441). */
  private static final Map<String, String> PUBLISHED_SECRETS = Map.of("hugegraph-default-token-secret", "FXQXbJtbCLxODc6tGci732pkH1cyf8Qg");
  private static final Pattern SIGNED_WITH_SECRET = Pattern.compile("\"alg\"\\s*:\\s*\"HS(256|384|512)\"");

  /** Passwords that products are delivered with. */
  private static final Map<String, String> DELIVERED_PASSWORDS = Map.of(
      "admin:admin", "activemq-admin-default", "tomcat:tomcat", "tomcat-manager-default", "weblogic:weblogic", "weblogic-common-default");
  private static final Pattern LOGIN = Pattern.compile(
      "(?i)(?:^|/)(?:admin|console|manager|host-manager|manage|management|api|jolokia|login|cas|oauth|securityrealm|webtools|accounting)(?:[;/]|$)");
  private static final Set<String> USER_FIELDS = Set.of("username", "user", "userid", "login", "loginid", "account", "jusername");
  private static final Set<String> PASSWORD_FIELDS = Set.of("password", "passwd", "pwd", "pass", "jpassword");

  private static final List<String> SCANNERS = List.of("sqlmap", "nikto", "nessus", "arachni", "webinspect", "acunetix", "appscan",
      "w3af", "masscan", "nmap", "zgrab", "dirbuster");

  private static final Pattern MARKUP = Pattern.compile("(?is)<\\s*script\\b|javascript\\s*:"
      + "|\\bon(?:error|load|click|dblclick|mouse[a-z]*|key[a-z]*|focus[a-z]*|blur|change|submit|reset|select|input|toggle|scroll|wheel"
      + "|contextmenu|copy|cut|paste|drag[a-z]*|drop|animation[a-z]*|transition[a-z]*|pointer[a-z]*|play[a-z]*|abort|unload|resize|show"
      + "|begin|finish|pageshow|pagehide|hashchange|popstate|message|storage|beforescriptexecute)\\s*=");

  private NamedRules() {}

  /** Looks at how a request came in, before the program reads anything of it. */
  static void arrived(RequestContext request) {
    String agent = request.headerValue("user-agent").trim().toLowerCase(Locale.ROOT);
    if ((agent.equals(NACOS_SERVER) || agent.startsWith(NACOS_SERVER + "/")) && !request.uri().toLowerCase(Locale.ROOT).startsWith(NACOS_REMOVAL)
        && NACOS_CONTROL.matcher(request.uri()).find()) {
      report("request_internal_identity", 90, "Request presents an internal service identity on a sensitive control path", request, "userAgent", agent);
    }
    String authorization = request.headerValue("authorization").trim();
    String secret = publishedSecretOf(authorization);
    if (secret != null) {
      report("request_default_jwt_secret", 95, "Bearer JWT is signed with a known default HMAC secret", request, "keyId", secret);
    }
    if (authorization.regionMatches(true, 0, "Basic ", 0, 6)) reportDeliveredPassword(request, "basic", decoded(authorization.substring(6).trim()));
    if (isAskedFor("request_scanner")) {
      for (String scanner : SCANNERS) {
        if (agent.contains(scanner)) report("request_scanner", 90, "Scanner-like user agent detected: " + scanner, request, "userAgent", agent);
      }
    }
  }

  /** Looks at the parameters {@code names}, which the program has just read. */
  static void read(RequestContext request, Set<String> names) {
    if (hasPassword(names)) reportDeliveredPassword(request, "form", firstOf(USER_FIELDS, request) + ':' + firstOf(PASSWORD_FIELDS, request));
    if (isAskedFor("xss_userinput")) reportMarkup(request, names);
  }

  private static String decoded(String login) {
    try {
      return new String(Base64.getDecoder().decode(login), StandardCharsets.UTF_8);
    } catch (IllegalArgumentException noSuchLogin) {
      return "";
    }
  }

  private static boolean hasPassword(Set<String> names) {
    for (String name : names) if (PASSWORD_FIELDS.contains(field(name)) || USER_FIELDS.contains(field(name))) return true;
    return false;
  }

  private static String field(String name) {
    return name.toLowerCase(Locale.ROOT).replace("_", "").replace("-", "");
  }

  private static void reportDeliveredPassword(RequestContext request, String mechanism, String login) {
    String known = DELIVERED_PASSWORDS.get(login.toLowerCase(Locale.ROOT));
    if (known == null || !LOGIN.matcher(request.uri()).find()) return;
    report("request_default_credential", 88, "Request uses a known default administrative credential on a control path", addressOf(request),
        "credentialId", known, "mechanism", mechanism, "username", login.substring(0, login.indexOf(':')));
  }

  private static String firstOf(Set<String> fields, RequestContext request) {
    for (Map.Entry<String, List<String>> parameter : request.inputParameters().entrySet()) {
      if (fields.contains(field(parameter.getKey())) && !parameter.getValue().isEmpty()) return parameter.getValue().get(0).trim();
    }
    return "";
  }

  private static void reportMarkup(RequestContext request, Set<String> names) {
    for (String name : names) {
      for (String value : request.inputParameters().getOrDefault(name, List.of())) {
        if (!MARKUP.matcher(value).find()) continue;
        String shown = value.length() <= 200 ? value : value.substring(0, 200);
        report("xss_userinput", 70, "XSS-like request parameter detected", request, "parameter", name, "value", shown);
      }
    }
  }

  private static boolean isAskedFor(String rule) {
    return HookEmission.policy().selectsAlgorithm(rule);
  }

  /** The name of the published secret with which the token in {@code authorization} is signed, or null. */
  private static String publishedSecretOf(String authorization) {
    if (!authorization.regionMatches(true, 0, "Bearer ", 0, 7) || authorization.length() > 8192) return null;
    String[] parts = authorization.substring(7).trim().split("\\.", -1);
    if (parts.length != 3) return null;
    try {
      Matcher signed = SIGNED_WITH_SECRET.matcher(new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8));
      if (!signed.find()) return null;
      byte[] signature = Base64.getUrlDecoder().decode(parts[2]);
      for (Map.Entry<String, String> secret : PUBLISHED_SECRETS.entrySet()) {
        Mac mac = Mac.getInstance("HmacSHA" + signed.group(1));
        mac.init(new SecretKeySpec(secret.getValue().getBytes(StandardCharsets.UTF_8), mac.getAlgorithm()));
        if (MessageDigest.isEqual(signature, mac.doFinal((parts[0] + '.' + parts[1]).getBytes(StandardCharsets.US_ASCII)))) return secret.getKey();
      }
    } catch (IllegalArgumentException | GeneralSecurityException noSuchToken) {
      return null;
    }
    return null;
  }

  /** Spark runs what it is sent. Only the deployment can say who may send it something. */
  static void beforeSparkSubmitDispatch(boolean creation, Object request, Class<?> api) {
    if (SparkSubmitRole.denied(creation, request, api)) reportSubmission("Spark", "SparkRest.handleSubmit");
  }

  static void afterYarnSubmitPrepared(Object prepared, Object request, Class<?> api) {
    if (prepared != null && ServletSubmitRole.denied("ohmyrasp.yarn.submitRole", request, api)) reportSubmission("YARN", "RMWebServices.submitApplication");
  }

  private static void reportSubmission(String service, String operation) {
    report("request_remote_job_submission", 95, service + " job submission lacks the deployment's required role", addressOf(OhMyRaspHooks.currentRequest()),
        "decision_basis", "required_submit_role_denied", "operation", operation);
  }

  /** The filter of DataEase finds a token wrong, says so, and lets the request pass (CVE-2025-49001). */
  static void beforeDataEaseFilterContinuation(String rejection) {
    if (rejection == null) return;
    report("request_jwt_verification_failure", 95, "Authentication filter continued the request after rejecting its credential",
        addressOf(OhMyRaspHooks.currentRequest()), "exception", rejection, "decision_basis", "rejected_token_dispatch", "operation", "FilterChain.doFilter");
  }

  /** The request without anything that may be a secret. */
  private static RequestContext addressOf(RequestContext request) {
    return request.rewritten("", Map.of(), Map.of());
  }

  private static void report(String rule, int confidence, String message, RequestContext request, String... details) {
    long started = System.nanoTime();
    var shown = new LinkedHashMap<String, String>();
    for (int i = 0; i < details.length; i += 2) shown.put(details[i], details[i + 1]);
    shown.putIfAbsent("uri", request.uri());
    shown.putIfAbsent("method", request.method());
    HookEmission.emit(Detection.log("request", rule, confidence, message, request, shown), started);
  }
}

package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.core.Action;
import io.ohmyrasp.agent.core.Assign;
import io.ohmyrasp.agent.core.Choice;
import io.ohmyrasp.agent.core.Connect;
import io.ohmyrasp.agent.core.Content;
import io.ohmyrasp.agent.core.Create;
import io.ohmyrasp.agent.core.Evaluate;
import io.ohmyrasp.agent.core.Include;
import io.ohmyrasp.agent.core.Load;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Query;
import io.ohmyrasp.agent.core.Resolve;
import io.ohmyrasp.agent.core.Serve;
import io.ohmyrasp.agent.core.Show;
import io.ohmyrasp.agent.core.Start;
import io.ohmyrasp.agent.core.UseFile;
import io.ohmyrasp.agent.core.Verdict;
import io.ohmyrasp.agent.http.BodyEvidence;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.observe.Operations;
import io.ohmyrasp.agent.rules.RuleIds;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/** Tells the rest of the agent what became of an operation. The rule of a finding is named after what was decided. */
public final class Findings {
  private static final String[] RULES = new String[Choice.values().length];
  private static final int[] ORDINALS = new int[RULES.length];
  /** Letters of a page that an event shows of what was decided, and on each side of that. */
  private static final int EXCERPT = 200;

  static {
    for (Choice choice : Choice.values()) {
      RULES[choice.ordinal()] = choice.name().toLowerCase(Locale.ROOT);
      ORDINALS[choice.ordinal()] = RuleIds.ordinalOf(RULES[choice.ordinal()]);
    }
  }

  private Findings() {}

  /** Whether nothing is to be looked at now: detection is off, or the agent itself is at work. */
  public static boolean areOff() {
    return HookEmission.detectionDisabled();
  }

  /**
   * Reports what was found in {@code operation}.
   *
   * @param content what was being interpreted, or null
   * @throws OhMyRaspBlockException when the operation must not happen
   */
  public static void report(Operation operation, Verdict verdict, Content content, RequestContext request, long started) {
    if (verdict.action() == Action.ALLOW) {
      Choice usual = operation.whole();
      if (usual != null) HookEmission.recordRuleTiming(ORDINALS[usual.ordinal()], false, started);
      askCustomer(operation, request, started);
      return;
    }
    if (operation instanceof Show) verdict = excerpt(verdict);
    Map<String, String> details = new LinkedHashMap<>();
    details.put("decision_basis", basis(verdict, content));
    if (verdict.place() != null) details.put(BodyEvidence.PARAMETER, name(verdict.place()));
    // The core also looks at the suffix of a file and at what goes into it. The path that a reader gets is only the path.
    details.put(operand(operation), operation instanceof UseFile file ? file.path() : operation instanceof Show ? verdict.text() : String.join(" ", operation.texts()));
    details.put("decided", verdict.part());
    int rule = verdict.choice().ordinal();
    Detection finding = Detection.log(RuleIds.hookOf(RULES[rule]), RULES[rule], 95, verdict.explain(), request, details);
    if (verdict.action() == Action.BLOCK) {
      HookEmission.emit(finding, started);
      return;
    }
    HookEmission.emitAdvisoryLog(finding);
    askCustomer(operation, request, started);
  }

  /** The same with less around it. The script of a page can be longer than all that anybody reads. */
  private static Verdict excerpt(Verdict verdict) {
    int to = Math.min(verdict.to(), verdict.from() + EXCERPT);
    int from = Math.max(0, verdict.from() - EXCERPT);
    String text = verdict.text().substring(from, Math.min(verdict.text().length(), to + EXCERPT));
    return new Verdict(verdict.action(), verdict.choice(), verdict.author(), text, verdict.from() - from, to - from, verdict.place());
  }

  /** The agent lets this pass. What a customer added may still stop it. */
  private static void askCustomer(Operation operation, RequestContext request, long started) {
    if (operation instanceof Query query) match("sql_regex", query.text(), request, started);
    if (operation instanceof Evaluate evaluate) match("eval_regex", evaluate.text(), request, started);
    if (SemanticHooks.isActive()) ask(operation, request.active() ? request : Operations.request());
  }

  /** Who decided: the request, a known attack, the kind of content, or nobody that we know. */
  private static String basis(Verdict verdict, Content content) {
    return switch (verdict.author()) {
      case OUTSIDE -> "request";
      case UNKNOWN, PROGRAM -> verdict.choice() == Choice.KNOWN_ATTACK ? "known_attack" : "unexplained";
      case CONTENT -> content == null ? "reflection" : content.kind().name().toLowerCase(Locale.ROOT);
    };
  }

  /** The name of the field alone, of a place such as {@code parameter id}. */
  private static String name(String place) {
    int space = place.indexOf(' ');
    return space < 0 || place.startsWith("answer ") ? place : place.substring(space + 1);
  }

  private static String operand(Operation operation) {
    if (operation instanceof Start) return "command";
    if (operation instanceof Query) return "query";
    if (operation instanceof UseFile || operation instanceof Serve) return "path";
    if (operation instanceof Create) return "className";
    if (operation instanceof Assign) return "property";
    if (operation instanceof Resolve) return "host";
    if (operation instanceof Evaluate) return "expression";
    if (operation instanceof Show) return "page";
    return "url";
  }

  /** Customers can name patterns that they never want to see in a query or in code. */
  private static void match(String rule, String text, RequestContext request, long started) {
    for (Pattern pattern : HookEmission.policy().compiledPatternsFor(rule)) {
      if (!pattern.matcher(text).find()) continue;
      HookEmission.emit(Detection.log(RuleIds.hookOf(rule), rule, 70, "The text matches a pattern of the policy", request,
          Map.of(rule.equals("sql_regex") ? "query" : "code", text, "regex", pattern.pattern(), "decision_basis", "policy_regex")), started);
      return;
    }
  }

  /** Customers can add rules of their own and ask a model about what the rules let pass. */
  private static void ask(Operation operation, RequestContext request) {
    String text = String.join(" ", operation.texts());
    if (operation instanceof Start) SemanticHooks.probeCommand("ProcessImpl.start", text, request);
    else if (operation instanceof Query) SemanticHooks.probeSql("Jdbc.execute", text, request);
    else if (operation instanceof Connect) SemanticHooks.probeSsrf("URL.openConnection", text, request);
    else if (operation instanceof Load) SemanticHooks.probeJndi("Context.lookup", text, request);
    else if (operation instanceof Evaluate) SemanticHooks.probeExpression("Expression.evaluate", text, request);
    else if (operation instanceof Include) SemanticHooks.probeXxe("XmlEntity.open", text, request);
    else if (operation instanceof Create) SemanticHooks.probeDeserialization("ObjectInputStream.resolveClass", text, request);
    else if (operation instanceof UseFile file) {
      if (file.use() == UseFile.Use.READ) SemanticHooks.probeReadFile("File.read", text, request);
      else if (file.use() == UseFile.Use.WRITE && request.headerValue("content-type").startsWith("multipart/")) SemanticHooks.probeFileUpload("File.write", text, request);
      else if (file.use() == UseFile.Use.WRITE) SemanticHooks.probeWriteFile("File.write", text, request);
    }
  }

  /** A hook of ours failed. The program goes on as if it were not there. */
  public static void failed(String hook, Throwable failure) {
    if (failure instanceof OhMyRaspBlockException blocked) throw blocked;
    HookEmission.quiet(hook, failure);
  }
}

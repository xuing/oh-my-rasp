package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.runtime.Installation;
import java.net.URI;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Rules and patterns that customers write themselves, beside those of the agent. */
class CustomersRulesTest extends ProgramTest {
  private static final String COMMAND = "{\"id\":\"no_marker\",\"hook\":\"command\",\"action\":\"block\",\"arg_contains\":\"marker\"%s}";

  private static void has(String mode, String rule) {
    Installation.is("{\"mode\":\"" + mode + "\",\"custom_rules\":[" + rule + "]}");
  }

  @Test
  void aRuleActsFromTheMomentItIsThereUntilItIsGone() {
    serve(FakeRequest.get("/render"), () -> start("printf", "marker"));
    has("block", COMMAND.formatted(",\"request_uri_prefix\":\"/render\""));
    serve(FakeRequest.get("/render"), () -> refused(() -> start("printf", "marker")));
    assertEquals(List.of("no_marker block"), events());
    serve(FakeRequest.get("/render"), () -> start("printf", "x"));
    serve(FakeRequest.get("/other"), () -> start("printf", "marker"));
    has("monitor", COMMAND.formatted(""));
    serve(FakeRequest.get("/render"), () -> start("printf", "marker"));
    assertEquals(List.of("no_marker block", "no_marker monitor"), events());
    Installation.is("{\"mode\":\"block\"}");
    serve(FakeRequest.get("/render"), () -> start("printf", "marker"));
    assertEquals(2, events().size());
  }

  @Test
  void aRuleOnlyStopsWhatARequestDoesUnlessItSaysMore() {
    has("block", COMMAND.formatted(""));
    allowed(() -> start("printf", "marker"));
    assertEquals(List.of("no_marker log"), events());
  }

  /** The hook that a customer names, and an operation that the agent itself lets pass. */
  @ParameterizedTest
  @CsvSource({"command", "sql", "ssrf", "jndi", "readfile", "writefile", "expression"})
  void aRuleCanLookAtEachKindOfOperation(String hook) {
    has("block", "{\"id\":\"mine\",\"hook\":\"" + hook + "\",\"action\":\"block\",\"arg_contains\":\"marker\"}");
    serve(FakeRequest.get("/any"), () -> refused(() -> {
      switch (hook) {
        case "command" -> start("printf", "marker");
        case "sql" -> OhMyRaspHooks.beforeSql(null, "select 1 from marker");
        case "ssrf" -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://192.0.2.9/marker").toURL());
        case "jndi" -> OhMyRaspHooks.beforeLookup("ldap://192.0.2.9/marker");
        case "readfile" -> OhMyRaspHooks.beforeRead("/srv/marker");
        case "writefile" -> OhMyRaspHooks.beforeWrite("/srv/marker");
        default -> OhMyRaspHooks.beforeEvaluate("ognl", "marker");
      }
    }));
    // The agent only makes a note that nobody can say who chose the place to look up.
    assertEquals(hook.equals("jndi") ? List.of("load_code log", "mine block") : List.of("mine block"), events());
  }

  @Test
  void aRuleAboutRequestsSeesWhatTheProgramReads() {
    has("block", "{\"id\":\"no_sample\",\"hook\":\"request\",\"action\":\"block\",\"when\":[{\"field\":\"request.param.label\",\"op\":\"equals\",\"value\":\"sample\"}]}");
    boolean[] reached = new boolean[1];
    serve(FakeRequest.get("/report?label=sample"), () -> reached[0] = true);
    assertFalse(reached[0]);
    var form = FakeRequest.form("/report").with("label", "sample");
    serve(form, () -> {
      refused(() -> form.getParameter("label"));
      refused(() -> form.getParameter("other"));
    });
    var json = FakeRequest.post("/report", "application/json", "{\"label\":\"sample\",\"password\":\"canary-17\"}");
    serve(json, () -> {
      refused(() -> json.readBody(4096));
      refused(() -> json.readBody(4096));
    });
    assertEquals(List.of("no_sample block", "no_sample block", "no_sample block"), events());
    assertFalse(log().contains("canary-17"), log());
  }

  @Test
  void theRulesOfTheAgentHaveTheFirstWord() {
    has("block", COMMAND.formatted(""));
    var request = FakeRequest.get("/run?name=marker%3Buptime");
    serve(request, () -> refused(() -> start("sh", "-c", "printf marker;uptime")));
    assertEquals(List.of("command_grammar block"), events());
  }

  @Test
  void aRuleOfTheCustomerStopsWhatTheAgentWouldOnlyRecord() {
    // Somebody who was let in reaches into the network: written down, unless a customer wants more.
    has("block", "{\"id\":\"no_status\",\"hook\":\"ssrf\",\"action\":\"block\",\"arg_contains\":\"/status\"}");
    var request = FakeRequest.get("/fetch?place=http://10.0.0.5/status").user("alice");
    serve(request, () -> refused(() -> OhMyRaspHooks.beforeUrlOpen(URI.create("http://10.0.0.5/status").toURL())));
    assertTrue(events().contains("no_status block"));
  }

  @Test
  void aPatternOfThePolicyIsLookedForInQueriesAndInCode() {
    Installation.hasPolicy("block", """
        {"hook":"sql","algorithm":"sql_regex","action":"block","expression":"query matches \\"MARKER_[0-9]+\\""},
        {"hook":"eval","algorithm":"eval_regex","action":"log","expression":"code matches \\"defineClass\\""}\
        """);
    serve(FakeRequest.get("/any"), () -> {
      refused(() -> OhMyRaspHooks.beforeSql(null, "select * from t where a = 'MARKER_17'"));
      allowed(() -> OhMyRaspHooks.beforeSql(null, "select * from t where a = 'MARKER_'"));
      allowed(() -> OhMyRaspHooks.beforeCompile("class A { void a() { defineClass(b); } }"));
    });
    assertEquals(List.of("sql_regex block", "eval_regex log"), events());
  }
}

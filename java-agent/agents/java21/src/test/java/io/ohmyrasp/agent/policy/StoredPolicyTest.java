package io.ohmyrasp.agent.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.decision.ControlDocument;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.rules.RuleIds;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** What customers stored while the rules had their old names goes on working. */
final class StoredPolicyTest {
  private static Detection finding(String rule) {
    return Detection.log(RuleIds.hookOf(rule), rule, 95, "stopped", RequestContext.empty(), Map.of());
  }

  @Test
  void aRuleWithAnOldNameDecidesAboutTheRuleThatCoversItNow() {
    // As the control plane stored them: the old id with the hook it had, the id in an expression, an id of an older agent.
    var stored = AgentPolicy.parse("""
        {"version":7,"status":"active","rules":[
          {"id":"a","hook":"jndi","algorithm":"jndi_disable_all","action":"log"},
          {"id":"b","hook":"xxe","action":"log","expression":"algorithm == \\"xxe_file\\""},
          {"id":"c","hook":"writefile","algorithm":"java8_file_script_write","action":"ignore"},
          {"id":"d","hook":"sql","algorithm":"sql_userinput","action":"block"}
        ]}
        """);
    assertTrue(stored.evaluate(finding("load_code"), "").controlled());
    assertEquals("log", stored.evaluate(finding("load_code"), "").detection().action());
    assertEquals("log", stored.evaluate(finding("read_private"), "").detection().action());
    assertTrue(stored.evaluate(finding("write_runnable"), "").ignored());
    assertEquals("block", stored.evaluate(finding("query_grammar"), "").detection().action());
  }

  @Test
  void aRuleForAWholeHookStillAsksForThatHook() {
    var stored = AgentPolicy.parse("""
        {"version":7,"status":"active","rules":[{"id":"a","hook":"command","action":"ignore"}]}
        """);
    assertTrue(stored.evaluate(finding("start_program"), "").ignored());
    assertFalse(stored.evaluate(finding("load_code"), "").ignored());
  }

  @Test
  void theHardeningAgainstReflectionCoversWhatTookTheOldHooksOver() {
    var stored = AgentPolicy.parse("""
        {"version":7,"status":"active","rules":[],"config":{"hardening":{"mode":"enforce","block_reflection_abuse":true}}}
        """);
    for (String rule : new String[] {"ognl_blacklist", "deserialization_blacklist", "jndi_disable_all"}) {
      assertEquals("block", stored.evaluate(finding(RuleIds.canonical(rule)), "").detection().action(), rule);
    }
  }

  @Test
  void aSwitchWithAnOldNameTurnsTheRuleOffThatCoversItNow() {
    var control = ControlDocument.parse("""
        {"revision":3,"algorithms":{"java11_sql_statement_injection":false,"command_common":true}}
        """);
    assertEquals(Map.of("query_grammar", false, "command_grammar", true), control.algorithms);
  }
}

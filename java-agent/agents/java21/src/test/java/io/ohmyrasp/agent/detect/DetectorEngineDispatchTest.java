package io.ohmyrasp.agent.detect;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.ohmyrasp.agent.model.RequestContext;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import org.junit.jupiter.api.Test;

class DetectorEngineDispatchTest {
  @Test
  void retainsFirstMatchOrderAndCredentialRedactionAcrossDomains() {
    var engine = new DetectorEngine();
    String basic = "Basic " + Base64.getEncoder().encodeToString("tomcat:tomcat".getBytes(StandardCharsets.UTF_8));
    var multiple = new RequestContext("GET", "/manager/html", "", Map.of(),
        Map.of("user-agent", "nikto", "authorization", basic));
    // The default-credential evidence heads the chain, but being alert-only it never decides the request:
    // the first-match consumer sees the chain as if that rule had not matched.
    var chain = engine.detectRequestEntryChain(multiple);
    assertEquals("request_default_credential", chain.get(0).algorithm());
    assertEquals(1, chain.size());
    assertEquals(java.util.Optional.empty(), engine.detectRequest(multiple));

    var credentials = new RequestContext("GET", "/manager/html", "", Map.of(), Map.of("authorization", basic))
        .withRemoteAddr("203.0.113.7");
    var finding = engine.detectRequestEntryChain(credentials).get(0);
    assertEquals("request_default_credential", finding.algorithm());
    assertEquals("Basic [redacted]", finding.request().headers().get("authorization"));
    assertEquals("203.0.113.7", finding.request().remoteAddr());
  }
}

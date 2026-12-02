package io.ohmyrasp.agent.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class InputCorrelationTest {

  @Test
  void suppressesSpuriousSubstringCollisionsForShortAlphanumericTokens() {
    Map<String, List<String>> params = new LinkedHashMap<String, List<String>>();
    params.put("q", Arrays.asList("id", "or", "in", "en", "10"));

    assertFalse(
        InputCorrelation.matchesAny("SELECT * FROM grid ORDER BY created_at LIMIT 1024", params, ""),
        "short alphanumeric params must not collide inside words like grid/ORDER/1024");
    assertFalse(
        InputCorrelation.matchesAny("/usr/bin/openssl enc -aes-256-cbc", params, ""),
        "'en' must not collide inside 'openssl' or 'enc'");
    assertFalse(
        InputCorrelation.matchesAny("SELECT order_id FROM invoices", params, ""),
        "'id'/'or'/'in' must not collide inside 'order_id' or 'invoices'");
  }

  @Test
  void matchesShortAlphanumericTokensAtRealTokenBoundaries() {
    Map<String, List<String>> idParam =
        Collections.singletonMap("cmd", Collections.singletonList("id"));
    assertTrue(InputCorrelation.matchesAny("/bin/sh -c id", idParam, ""));
    assertTrue(InputCorrelation.matchesAny("id;uname -a", idParam, ""));
    assertTrue(InputCorrelation.matchesAny("Runtime.getRuntime().exec(\"id\")", idParam, ""));
    assertTrue(InputCorrelation.matchesAny("/tmp/id.sh", idParam, ""));

    Map<String, List<String>> numParam =
        Collections.singletonMap("n", Collections.singletonList("10"));
    assertTrue(InputCorrelation.matchesAny("/srv/reports/report-10.txt", numParam, ""));
    assertFalse(InputCorrelation.matchesAny("/srv/reports/report-1024.txt", numParam, ""));
  }

  @Test
  void preservesSubstringMatchingForDelimiterBearingShortTokens() {
    Map<String, List<String>> traversal =
        Collections.singletonMap("p", Collections.singletonList("../"));
    assertTrue(InputCorrelation.matchesAny("/var/www/app../etc/passwd", traversal, ""));

    Map<String, List<String>> sqli =
        Collections.singletonMap("u", Collections.singletonList("'--"));
    assertTrue(InputCorrelation.matchesAny("SELECT * FROM users WHERE name='admin'--'", sqli, ""));
  }

  @Test
  void correlatesSingleAndDoubleUrlEncodedParameters() {
    Map<String, List<String>> singleEncoded =
        Collections.singletonMap("file", Collections.singletonList("..%2F..%2Fetc%2Fpasswd"));
    assertTrue(InputCorrelation.matchesAny("/srv/app/../../etc/passwd", singleEncoded, ""));

    Map<String, List<String>> doubleEncoded =
        Collections.singletonMap("file", Collections.singletonList("%252e%252e%252fetc%252fpasswd"));
    assertTrue(InputCorrelation.matchesAny("/srv/app/../etc/passwd", doubleEncoded, ""));
  }

  @Test
  void correlatesJsonUnicodeAndHtmlEntityEncodedParameters() {
    Map<String, List<String>> unicodeParam =
        Collections.singletonMap("cmd", Collections.singletonList("\\u0063at /etc/passwd"));
    assertTrue(InputCorrelation.matchesAny("/bin/sh -c cat /etc/passwd", unicodeParam, ""));

    Map<String, List<String>> htmlParam =
        Collections.singletonMap("expr", Collections.singletonList("&lt;script&gt;alert&#40;1&#41;&lt;/script&gt;"));
    assertTrue(InputCorrelation.matchesAny("<script>alert(1)</script>", htmlParam, ""));
  }

  @Test
  void correlatesPrintableBase64EncodedParametersWithoutMatchingPlainWordsOrBinary() {
    String b64Cmd = Base64.getEncoder().encodeToString("cat /etc/passwd".getBytes(StandardCharsets.UTF_8));
    Map<String, List<String>> b64Param =
        Collections.singletonMap("payload", Collections.singletonList(b64Cmd));
    assertTrue(InputCorrelation.matchesAny("/bin/sh -c cat /etc/passwd", b64Param, ""));

    String b64Short = Base64.getEncoder().encodeToString("id".getBytes(StandardCharsets.UTF_8));
    assertEquals("aWQ=", b64Short);
    Map<String, List<String>> b64IdParam =
        Collections.singletonMap("payload", Collections.singletonList(b64Short));
    assertTrue(InputCorrelation.matchesAny("/bin/sh -c id", b64IdParam, ""));
    assertFalse(
        InputCorrelation.matchesAny("SELECT * FROM grid", b64IdParam, ""),
        "decoded short base64 token 'id' must still obey token boundaries");

    // Binary base64 (random non-ASCII bytes) must not decode into spurious text variants.
    String binaryB64 = Base64.getEncoder().encodeToString(new byte[] {(byte) 0xFF, 0x00, (byte) 0x80, 0x01, (byte) 0xFE, 0x7F});
    assertEquals(1, InputCorrelation.representations(binaryB64).size());

    // Plain 8-char English words are not printable Base64 either.
    assertEquals(1, InputCorrelation.representations("username").size());
    assertEquals(1, InputCorrelation.representations("document").size());
  }

  @Test
  void correlatesSignificantParameterNamesAndRawBody() {
    Map<String, List<String>> ognlKey =
        Collections.singletonMap("(#_memberAccess=@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS)", Collections.singletonList(""));
    assertTrue(
        InputCorrelation.matchesAny(
            "(#_memberAccess=@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS)", ognlKey, ""));

    // Plain alphanumeric parameter name is not significant.
    Map<String, List<String>> plainKey =
        Collections.singletonMap("username_field", Collections.singletonList("alice"));
    assertFalse(InputCorrelation.matchesAny("SELECT username_field FROM users", plainKey, ""));

    // Raw body correlation supports direct and JSON Unicode-escaped values (len >= 8).
    assertTrue(
        InputCorrelation.matchesAny(
            "cat /etc/passwd", Collections.<String, List<String>>emptyMap(), "{\"cmd\":\"\\u0063at /etc/passwd\"}"));
    assertFalse(
        InputCorrelation.matchesAny(
            "short", Collections.<String, List<String>>emptyMap(), "{\"x\":\"short\"}"));
  }
}

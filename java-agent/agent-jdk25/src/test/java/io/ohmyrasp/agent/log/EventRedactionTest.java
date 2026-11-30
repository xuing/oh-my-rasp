package io.ohmyrasp.agent.log;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.runtime.ShirudoDefaults;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Verifies unified {@link io.ohmyrasp.agent.redact.EventRedactor} scrubbing on the primary
 * {@link JsonEventLogger} output: Referer URL credentials, rule messages without a request body,
 * SQL literal passwords, JNDI URL credentials, and OS command secrets.
 */
final class EventRedactionTest {

  @Test
  void primaryJsonEventRedactsRefererUriMessageSqlJndiAndCommandSecrets() {
    ByteArrayOutputStream stdout = new ByteArrayOutputStream();
    ByteArrayOutputStream stderr = new ByteArrayOutputStream();
    JsonEventLogger logger =
        JsonEventLogger.newForTesting(
            ShirudoDefaults.absent(),
            "stdout",
            0,
            true,
            new PrintStream(stdout, true, StandardCharsets.UTF_8),
            new PrintStream(stderr, true, StandardCharsets.UTF_8));

    Map<String, String> headers = new LinkedHashMap<>();
    headers.put("Referer", "https://alice:s3cr3t@example.com/dashboard?token=ref_tok");
    headers.put("Authorization", "Bearer top_secret_jwt");
    headers.put("X-Api-Key", "api_secret_value");
    headers.put("Cookie", "session=cookie_secret");

    RequestContext request =
        new RequestContext(
            "GET",
            "https://uriuser:uripass@example.com/search",
            "next=https://q_user:q_pass@cb.example/x&password=q_secret",
            Map.of("next", List.of("https://p_user:p_pass@cb.example/p")),
            headers,
            "");

    Map<String, String> details = new LinkedHashMap<>();
    details.put("query", "CREATE USER 'u'@'%' IDENTIFIED BY 'sql_secret_pw'; SELECT 1 FROM dual WHERE password = 'where_pw' OR 1=1");
    details.put("command", "AWS_SECRET_ACCESS_KEY=aws_sec_val mysql -u root -pmysql_pw --password=flag_pw https://c_user:c_pass@host/");
    details.put("name", "ldap://jndi_user:jndi_pass@evil.example:389/Exploit");

    Detection detection =
        new Detection(
            Instant.parse("2026-01-01T00:00:00Z"),
            "sql",
            "sql_policy",
            "block",
            95,
            "Blocked access via https://msg_user:msg_pass@example.com/ with PASSWORD 'msg_sql_pw'",
            request,
            details);

    logger.log(detection);

    String json = stdout.toString(StandardCharsets.UTF_8);
    for (String secret :
        new String[] {
          "s3cr3t",
          "ref_tok",
          "top_secret_jwt",
          "api_secret_value",
          "cookie_secret",
          "uripass",
          "q_pass",
          "q_secret",
          "p_pass",
          "sql_secret_pw",
          "where_pw",
          "aws_sec_val",
          "mysql_pw",
          "flag_pw",
          "c_pass",
          "jndi_pass",
          "msg_pass",
          "msg_sql_pw",
        }) {
      assertFalse(json.contains(secret), "secret leaked into primary JSON event: " + secret + "\n" + json);
    }

    // Investigation structure remains intact.
    assertTrue(json.contains("https://[redacted]@example.com/dashboard?token=[redacted]"), json);
    assertTrue(json.contains("IDENTIFIED BY '[redacted]'"), json);
    assertTrue(json.contains("OR 1=1"), json);
    assertTrue(json.contains("AWS_SECRET_ACCESS_KEY=[redacted]"), json);
    assertTrue(json.contains("-p[redacted]"), json);
    assertTrue(json.contains("--password=[redacted]"), json);
    assertTrue(json.contains("ldap://[redacted]@evil.example:389/Exploit"), json);
  }

  @Test
  void primaryRedactsLongSqlBeforeTruncationPercentEncodedQueryUrlsAndPreservesFilePaths() {
    ByteArrayOutputStream stdout = new ByteArrayOutputStream();
    ByteArrayOutputStream stderr = new ByteArrayOutputStream();
    JsonEventLogger logger =
        JsonEventLogger.newForTesting(
            ShirudoDefaults.absent(),
            "stdout",
            0,
            true,
            new PrintStream(stdout, true, StandardCharsets.UTF_8),
            new PrintStream(stderr, true, StandardCharsets.UTF_8));

    // SQL whose IDENTIFIED BY password literal straddles JdbcDetector's 240-char abbreviation cutoff.
    String pad = "a".repeat(215);
    String longSql =
        "SELECT '" + pad + "' FROM dual WHERE 1=1 OR 1=1; ALTER USER u IDENTIFIED BY 'long_sql_secret_tail_999'";
    RequestContext request =
        new RequestContext(
            "GET",
            "/reports",
            "next=https%3A%2F%2Falice%3Aenc_query_secret%40cb.example%2Fhook&page=2",
            Map.of("next", List.of("https%3A%2F%2Falice%3Aenc_param_secret%40cb.example%2Fhook")),
            Map.of("Referer", "https%3A%2F%2Falice%3Aenc_ref_secret%40cb.example%2F"),
            "");

    Detection sqlFinding =
        io.ohmyrasp.agent.detect.JdbcDetector.detectSql(longSql, request).orElseThrow();
    logger.log(sqlFinding);

    Detection pathFinding =
        new Detection(
            Instant.parse("2026-01-01T00:00:00Z"),
            "file",
            "file_sensitive_read",
            "log",
            80,
            "Read /srv/reports/Quarterly -preview final.txt",
            request,
            Map.of("path", "/srv/reports/Quarterly -preview final.txt"));
    logger.log(pathFinding);

    String json = stdout.toString(StandardCharsets.UTF_8);
    assertFalse(json.contains("long_sql_secret"), "truncated SQL secret prefix leaked:\n" + json);
    assertFalse(json.contains("enc_query_secret"), "percent-encoded query URL secret leaked:\n" + json);
    assertFalse(json.contains("enc_param_secret"), "percent-encoded parameter URL secret leaked:\n" + json);
    assertFalse(json.contains("enc_ref_secret"), "percent-encoded Referer URL secret leaked:\n" + json);
    assertTrue(json.contains("/srv/reports/Quarterly -preview final.txt"),
        "benign file path containing -preview must not be corrupted:\n" + json);
  }
}

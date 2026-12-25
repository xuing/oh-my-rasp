package io.ohmyrasp.agent.redact;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

final class EventRedactorTest {

  @Test
  void cleanStringsTakeZeroAllocationFastPath() {
    String uri = "/api/v1/orders";
    String query = "page=2&sort=asc";
    String header = "application/json";
    String message = "Server-side script file write detected";
    String sql = "SELECT id, name FROM users WHERE name = 'alice' OR 1=1";
    String cmd = "/bin/sh -c printf ok; printf done";

    assertSame(uri, EventRedactor.redactRequestUri(uri));
    assertSame(query, EventRedactor.redactQuery(query));
    assertSame(header, EventRedactor.redactHeaderValue("Content-Type", header));
    assertSame(message, EventRedactor.redactMessage(message));
    assertSame(sql, EventRedactor.redactSqlCredentials(sql));
    assertSame(cmd, EventRedactor.redactCommandCredentials(cmd));
  }

  @Test
  void scrubsUrlCredentialsInUriQueryRefererHeadersAndMessages() {
    assertEquals(
        "https://[redacted]@example.com/login?token=[redacted]",
        EventRedactor.redactHeaderValue("Referer", "https://alice:s3cr3t@example.com/login?token=xyz"));
    assertEquals(
        "Bearer [redacted]",
        EventRedactor.redactHeaderValue("Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.secret"));
    assertEquals(
        "Basic [redacted]",
        EventRedactor.redactHeaderValue("Authorization", "Basic YWxpY2U6czNjcjN0"));
    assertEquals("[redacted]", EventRedactor.redactHeaderValue("Cookie", "JSESSIONID=abc123"));
    assertEquals("[redacted]", EventRedactor.redactHeaderValue("X-Api-Key", "sk-live-999"));

    assertEquals(
        "https://[redacted]@proxy.internal/admin?next=https://[redacted]@cb.example/x&password=[redacted]",
        EventRedactor.redactRequestUri(
            "https://bob:pw123@proxy.internal/admin?next=https://u:p@cb.example/x&password=secret"));

    assertEquals(
        "Outbound lookup to ldap://[redacted]@evil.example:389/Exploit",
        EventRedactor.redactMessage("Outbound lookup to ldap://admin:s3cr3t@evil.example:389/Exploit"));
  }

  @Test
  void scrubsSqlLiteralCredentialsWhilePreservingStructure() {
    String createUser = "CREATE USER 'app'@'%' IDENTIFIED BY 'S3cr3t!Pass' /* comment */";
    String cleanCreate = EventRedactor.redactSqlCredentials(createUser);
    assertEquals("CREATE USER 'app'@'%' IDENTIFIED BY '[redacted]' /* comment */", cleanCreate);
    assertFalse(cleanCreate.contains("S3cr3t!Pass"));

    String alterPg = "ALTER USER postgres WITH PASSWORD 'pg_super_secret'";
    assertEquals(
        "ALTER USER postgres WITH PASSWORD '[redacted]'",
        EventRedactor.redactSqlCredentials(alterPg));

    String mysqlPlugin = "ALTER USER 'u'@'localhost' IDENTIFIED WITH mysql_native_password BY 'my''pw'";
    assertEquals(
        "ALTER USER 'u'@'localhost' IDENTIFIED WITH mysql_native_password BY '[redacted]'",
        EventRedactor.redactSqlCredentials(mysqlPlugin));

    String whereSql = "SELECT * FROM users WHERE password = 'hunter2' OR 1=1 --";
    String cleanWhere = EventRedactor.redactSqlCredentials(whereSql);
    assertEquals("SELECT * FROM users WHERE password = '[redacted]' OR 1=1 --", cleanWhere);
    assertTrue(cleanWhere.contains("OR 1=1 --"));

    String fnSql = "SELECT PASSWORD('rawpass')";
    assertEquals("SELECT PASSWORD('[redacted]')", EventRedactor.redactSqlCredentials(fnSql));
  }

  @Test
  void scrubsCommandArgumentsEnvSecretsAndUrlsWhilePreservingBenignFlags() {
    String cmd =
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG mysql -u root -ps3cr3t --password=otherpass "
            + "https://alice:topsecret@db.internal/dump";
    String scrubbed = EventRedactor.redactDetail("command", cmd);
    assertFalse(scrubbed.contains("wJalrXUtnFEMI"), scrubbed);
    assertFalse(scrubbed.contains("s3cr3t"), scrubbed);
    assertFalse(scrubbed.contains("otherpass"), scrubbed);
    assertFalse(scrubbed.contains("topsecret"), scrubbed);
    assertTrue(scrubbed.contains("AWS_SECRET_ACCESS_KEY=[redacted]"), scrubbed);
    assertTrue(scrubbed.contains("-p[redacted]"), scrubbed);
    assertTrue(scrubbed.contains("--password=[redacted]"), scrubbed);
    assertTrue(scrubbed.contains("https://[redacted]@db.internal/dump"), scrubbed);
    assertTrue(scrubbed.contains("-u root"), scrubbed);

    assertEquals("mysql -password [redacted] db", EventRedactor.redactDetail("command", "mysql -password s3cr3t db"));

    for (String json : new String[] {"{\"password\":\"%s\",\"id\":\"7\"}", "{\"password\": \"%s\", \"id\": \"7\"}"}) {
      assertEquals(json.replace("%s", "[redacted]"), EventRedactor.redactMessage(json.replace("%s", "s3cr3t")));
    }

    // Curl basic auth and Bearer header.
    String curl = "curl -u bob:mysecret -H \"Authorization: Bearer tok_12345\" https://api.example/v1";
    String scrubbedCurl = EventRedactor.redactCommandCredentials(curl);
    assertFalse(scrubbedCurl.contains("mysecret"), scrubbedCurl);
    assertFalse(scrubbedCurl.contains("tok_12345"), scrubbedCurl);
    assertTrue(scrubbedCurl.contains("-u [redacted]"), scrubbedCurl);
    assertTrue(scrubbedCurl.contains("Authorization: Bearer [redacted]"), scrubbedCurl);

    // Space-separated -p with sshpass, and safe flags like mkdir -p /tmp or find -path stay intact.
    assertEquals(
        "sshpass -p [redacted] ssh root@host",
        EventRedactor.redactCommandCredentials("sshpass -p hunter2 ssh root@host"));
    assertEquals(
        "PWD=/var/app mkdir -p /tmp/out && find /tmp -path '*.log' -print",
        EventRedactor.redactCommandCredentials(
            "PWD=/var/app mkdir -p /tmp/out && find /tmp -path '*.log' -print"));
  }

  @Test
  void scrubsUnterminatedSqlQuotesUrlEncodedQueryCredentialsAndPreservesFilePaths() {
    // 1. Unterminated SQL quote (e.g., from a truncated string) must never leak its secret prefix.
    String truncatedSql = "CREATE USER 'app'@'%' IDENTIFIED BY 'unterminated_secr";
    String scrubbedSql = EventRedactor.redactSqlCredentials(truncatedSql);
    assertFalse(scrubbedSql.contains("unterminated_secr"), scrubbedSql);
    assertEquals("CREATE USER 'app'@'%' IDENTIFIED BY '[redacted]", scrubbedSql);

    // 2. Percent-encoded URL credentials in query values (including non-keyword passwords that
    // Redaction.redactedQuery alone would not match) are scrubbed while preserving keys/separators.
    String encodedQuery = "next=https%3A%2F%2Falice%3As3cr3t%40host%2Fcallback&page=2&q=hello%20world";
    String scrubbedQuery = EventRedactor.redactQuery(encodedQuery);
    assertFalse(scrubbedQuery.contains("alice"), scrubbedQuery);
    assertFalse(scrubbedQuery.contains("s3cr3t"), scrubbedQuery);
    assertEquals("next=https://[redacted]@host/callback&page=2&q=hello%20world", scrubbedQuery);

    String encodedReferer = "https://app.example/login?next=https%3A%2F%2Fbob%3Atop_pw%40target.example%2F";
    String scrubbedReferer = EventRedactor.redactHeaderValue("Referer", encodedReferer);
    assertFalse(scrubbedReferer.contains("top_pw"), scrubbedReferer);
    assertEquals("https://app.example/login?next=https://[redacted]@target.example/", scrubbedReferer);

    // 3. Command flag redaction (-p...) must NEVER touch generic file paths or path messages.
    String benignPath = "/srv/reports/Quarterly -preview final.txt";
    assertEquals(benignPath, EventRedactor.redactDetail("path", benignPath));
    assertEquals(benignPath, EventRedactor.redactDetail("file", benignPath));
    assertEquals(
        "Blocked read of " + benignPath,
        EventRedactor.redactMessage("Blocked read of " + benignPath));
  }

  @Test
  void aPathThatEndsInPasswdIsNoSecret() {
    for (String text : new String[] {"with \"/etc/passwd\" in \"/etc/passwd\".", "copy 'C:\\passwd' to 'D:\\x'"}) assertEquals(text, EventRedactor.redactMessage(text));
    assertEquals("//user/password='[redacted]'", EventRedactor.redactMessage("//user/password='hunter2'"));
    assertEquals("SET/**/PASSWORD'[redacted]'", EventRedactor.redactMessage("SET/**/PASSWORD'hunter2'"));
  }
}

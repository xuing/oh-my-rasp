package io.ohmyrasp.agent.redact;

import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.util.Redaction;

/**
 * Removes credentials from what the agent writes to an event and from what it sends to the decision model.
 *
 * <p>Builds on {@link Redaction} to scrub credentials consistently across request URIs, query
 * strings, headers (including {@code Referer} URL credentials and sensitive auth/cookie headers),
 * parameters, rule {@code message} strings (with or without a request body), and event details
 * (SQL literal passwords, JNDI/JDBC/HTTP URLs, and OS command arguments / secret env vars) while
 * keeping structure intact for security investigation.
 *
 * <p>Plain Java 8 with zero {@code invokedynamic}, zero regular expressions, and fast-path scans
 * that allocate nothing on clean strings.
 */
public final class EventRedactor {
  public static final String MARKER = Redaction.MARKER;

  private static final String[] SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "access-token",
    "refresh-token",
    "id-token",
    "x-csrf-token",
    "x-xsrf-token",
  };

  private static final String[] SECRET_CLI_FLAGS = {
    "password",
    "passwd",
    "pass",
    "token",
    "secret",
    "api-key",
    "apikey",
    "access-token",
    "refresh-token",
    "auth-token",
    "auth",
    "credential",
    "credentials",
    "proxy-user",
    "storepass",
    "keypass",
    "truststore-password",
    "keystore-password",
    "db-pass",
    "db-password",
    "mysql-password",
    "pgpassword",
  };

  private static final String[] SAFE_SINGLE_DASH_P_FLAGS = {
    "-path",
    "-print",
    "-print0",
    "-printf",
    "-prune",
    "-perm",
    "-pid",
    "-port",
    "-profile",
    "-prefix",
    "-plugin",
    "-parent",
    "-parents",
  };

  private static final String[] PASSWORD_FLAG_TOOLS = {
    "mysql",
    "mysqldump",
    "mariadb",
    "sshpass",
    "7z",
    "7za",
    "unzip",
    "zip",
    "redis-cli",
    "mongo",
    "mongosh",
    "sqlcmd",
    "psql",
  };

  private static final String[] SECRET_ENV_EXACT = {
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "access_key",
    "private_key",
    "auth",
    "credential",
    "credentials",
    "mysql_pwd",
    "pgpassword",
    "rediscli_auth",
    "aws_secret_access_key",
    "aws_session_token",
    "github_token",
    "gh_token",
    "openai_api_key",
    "anthropic_api_key",
  };

  private static final String[] SECRET_ENV_SUFFIXES = {
    "_password",
    "_passwd",
    "_pwd",
    "_secret",
    "_token",
    "_api_key",
    "_apikey",
    "_access_key",
    "_private_key",
    "_auth",
    "_credential",
    "_credentials",
  };

  private static final String[] COMMAND_DETAIL_KEYS = {
    "command",
    "cmd",
    "argv",
    "arguments",
    "args",
    "shell",
    "script",
    "exec",
    "env",
    "environment",
    "cmdline",
  };

  private static final String[] SQL_DETAIL_KEYS = {
    "query",
    "sql",
    "statement",
    "identifier",
  };

  private EventRedactor() {}

  /** The path alone, which is all that an event about a rule tells of a request's address. */
  public static String requestPath(String uri) {
    int end = 0;
    while (end < uri.length() && uri.charAt(end) != '?' && uri.charAt(end) != '#') end++;
    String path = redactRequestUri(uri.substring(0, end));
    return path.substring(0, Math.min(path.length(), 1200));
  }

  /** Scrubs URL credentials and sensitive query parameters from a request URI. */
  public static String redactRequestUri(String uri) {
    if (uri == null || uri.isEmpty()) {
      return uri;
    }
    int q = uri.indexOf('?');
    boolean hasScheme = uri.indexOf("://") >= 0;
    if (q < 0 && !hasScheme) {
      return uri;
    }
    if (q < 0) {
      return Redaction.redactedUrls(uri);
    }
    String base = uri.substring(0, q);
    String query = uri.substring(q + 1);
    String cleanBase = hasScheme ? Redaction.redactedUrls(base) : base;
    String cleanQuery = redactQuery(query);
    if (cleanBase == base && cleanQuery == query) {
      return uri;
    }
    return cleanBase + "?" + cleanQuery;
  }

  /**
   * Scrubs sensitive query parameters and URL credentials embedded inside raw or percent-encoded
   * query values while preserving query keys and {@code &} separators.
   */
  public static String redactQuery(String query) {
    if (query == null || query.isEmpty()) {
      return query;
    }
    String afterParams = Redaction.redactedQuery(query);
    return redactQueryUrlValues(afterParams);
  }

  private static String redactQueryUrlValues(String query) {
    if (query.indexOf("://") < 0 && query.indexOf('%') < 0) {
      return query;
    }
    StringBuilder out = null;
    int copied = 0;
    int len = query.length();
    int segStart = 0;
    while (segStart <= len) {
      int amp = query.indexOf('&', segStart);
      int segEnd = amp < 0 ? len : amp;
      int eq = query.indexOf('=', segStart);
      int valStart = (eq >= 0 && eq < segEnd) ? eq + 1 : segStart;
      if (valStart < segEnd) {
        String val = query.substring(valStart, segEnd);
        String scrubbed = redactPossiblyEncodedUrlValue(val);
        if (scrubbed != val && !scrubbed.equals(val)) {
          if (out == null) {
            out = new StringBuilder(len + 16);
          }
          out.append(query, copied, valStart).append(scrubbed);
          copied = segEnd;
        }
      }
      if (amp < 0) {
        break;
      }
      segStart = amp + 1;
    }
    if (out == null) {
      return query;
    }
    return out.append(query, copied, len).toString();
  }

  private static String redactPossiblyEncodedUrlValue(String val) {
    if (val.isEmpty() || MARKER.equals(val)) {
      return val;
    }
    if (val.indexOf('%') >= 0) {
      String decoded = val;
      for (int round = 0; round < 4 && decoded.indexOf('%') >= 0; round++) {
        String next = percentDecode(decoded);
        if (next.equals(decoded)) {
          break;
        }
        decoded = next;
      }
      if (decoded.indexOf("://") >= 0 || decoded.indexOf('?') >= 0) {
        String scrubbedDecoded = redactRequestUri(decoded);
        if (!scrubbedDecoded.equals(decoded)) {
          return scrubbedDecoded;
        }
      }
    }
    if (val.indexOf("://") >= 0 || val.indexOf('?') >= 0) {
      return redactRequestUri(val);
    }
    return val;
  }

  private static String percentDecode(String text) {
    int len = text.length();
    StringBuilder out = new StringBuilder(len);
    for (int i = 0; i < len; i++) {
      char ch = text.charAt(i);
      if (ch == '%' && i + 2 < len) {
        int hi = hexDigit(text.charAt(i + 1));
        int lo = hexDigit(text.charAt(i + 2));
        if (hi >= 0 && lo >= 0) {
          out.append((char) ((hi << 4) | lo));
          i += 2;
          continue;
        }
      }
      out.append(ch);
    }
    return out.toString();
  }

  private static int hexDigit(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
  }

  /**
   * Scrubs sensitive header values (preserving {@code Bearer } / {@code Basic } schemes) and URL
   * credentials inside non-sensitive headers such as {@code Referer} or {@code Location}.
   */
  public static String redactHeaderValue(String name, String value) {
    String normalized = name == null ? "" : RuleIds.asciiLowerTrim(name);
    if (contains(SENSITIVE_HEADERS, normalized) || Redaction.namesCredential(name)) {
      if (value == null || isBlank(value)) {
        return "";
      }
      String trimmed = value.trim();
      if (trimmed.regionMatches(true, 0, "Bearer ", 0, 7)) {
        return "Bearer " + MARKER;
      }
      if (trimmed.regionMatches(true, 0, "Basic ", 0, 6)) {
        return "Basic " + MARKER;
      }
      return MARKER;
    }
    if (value == null || value.isEmpty()) {
      return value;
    }
    if (value.indexOf('?') >= 0) {
      return redactRequestUri(value);
    }
    if (value.indexOf("://") < 0 && value.indexOf('%') < 0) {
      return value;
    }
    return redactPossiblyEncodedUrlValue(value);
  }

  /** Scrubs sensitive request parameters and URL credentials inside non-sensitive parameter values. */
  public static String redactParameterValue(String name, String value) {
    if (value == null || isBlank(value)) {
      return value;
    }
    if (Redaction.isRedactedParameterName(name) || Redaction.namesCredential(name)) {
      return MARKER;
    }
    if (value.indexOf('?') >= 0) {
      return redactRequestUri(value);
    }
    if (value.indexOf("://") < 0 && value.indexOf('%') < 0) {
      return value;
    }
    return redactPossiblyEncodedUrlValue(value);
  }

  private static String redactEncodedUrlsInText(String text) {
    if (text == null || text.indexOf('%') < 0) {
      return text;
    }
    StringBuilder out = null;
    int copied = 0;
    int len = text.length();
    int i = 0;
    while (i < len) {
      while (i < len && isTextUrlDelimiter(text.charAt(i))) {
        i++;
      }
      int start = i;
      boolean hasPercent = false;
      boolean hasQuery = false;
      while (i < len && !isTextUrlDelimiter(text.charAt(i))) {
        char ch = text.charAt(i);
        if (ch == '%') hasPercent = true;
        else if (ch == '?') hasQuery = true;
        i++;
      }
      if (!hasPercent || i <= start) {
        continue;
      }
      String token = text.substring(start, i);
      String scrubbed =
          (hasQuery && token.indexOf("://") >= 0)
              ? redactRequestUri(token)
              : redactPossiblyEncodedUrlValue(token);
      if (scrubbed != token && !scrubbed.equals(token)) {
        if (out == null) {
          out = new StringBuilder(len + 16);
        }
        out.append(text, copied, start).append(scrubbed);
        copied = i;
      }
    }
    if (out == null) {
      return text;
    }
    return out.append(text, copied, len).toString();
  }

  private static boolean isTextUrlDelimiter(char ch) {
    return ch <= ' ' || ch == '"' || ch == '\'' || ch == '<' || ch == '>' || ch == '`';
  }

  /**
   * Scrubs URL credentials, SQL literal secrets, and unambiguous command secrets from a rule
   * {@code message}. Bare {@code -p<word>} tokens are only redacted in messages when a known
   * password-flag tool is present so prose or file paths like {@code -preview} are never mangled.
   */
  public static String redactMessage(String message) {
    if (message == null || message.isEmpty()) {
      return message;
    }
    String current = Redaction.redactedUrls(message);
    current = redactEncodedUrlsInText(current);
    current = redactSqlCredentials(current);
    current = redactCommandCredentials(current, false);
    return current;
  }

  /**
   * Scrubs URL/JNDI/JDBC credentials, SQL literal passwords, and OS command secrets from a detail
   * value. Command-specific CLI flag redaction ({@code -p...}, {@code --password=...}, etc.) is
   * scoped strictly to command detail keys so generic file paths stay untouched.
   */
  public static String redactDetail(String key, String value) {
    if (value == null || value.isEmpty()) {
      return value;
    }
    String normalizedKey = key == null ? "" : RuleIds.asciiLowerTrim(key);
    String current =
        value.indexOf("://") >= 0 && value.indexOf('?') >= 0
            ? redactRequestUri(value)
            : Redaction.redactedUrls(value);
    current = redactEncodedUrlsInText(current);
    if (contains(SQL_DETAIL_KEYS, normalizedKey) || normalizedKey.isEmpty()) {
      current = redactSqlCredentials(current);
    }
    if (contains(COMMAND_DETAIL_KEYS, normalizedKey)) {
      current = redactCommandCredentials(current, true);
    }
    return current;
  }

  /**
   * Scrubs literal password values in SQL statements such as {@code IDENTIFIED BY '...'},
   * {@code IDENTIFIED WITH plugin BY '...'}, {@code PASSWORD '...'}, {@code PASSWORD = '...'},
   * {@code PASSWORD('...')}, and {@code SECRET '...'}, and in JSON such as {@code "password": "..."}. Zero
   * allocations on clean strings.
   */
  public static String redactSqlCredentials(String text) {
    if (text == null || text.length() < 8) {
      return text;
    }
    if (text.indexOf('\'') < 0 && text.indexOf('"') < 0) {
      return text;
    }
    StringBuilder out = null;
    int copied = 0;
    int len = text.length();
    int i = 0;
    while (i < len) {
      char ch = text.charAt(i);
      if (!isAsciiLetter(ch)) {
        i++;
        continue;
      }
      int wordStart = i;
      while (i < len && isAsciiIdent(text.charAt(i))) {
        i++;
      }
      int wordLen = i - wordStart;
      int literalStart = -1;
      // The quote after "/etc/passwd" ends a path. It does not begin a literal.
      if (i < len && (text.charAt(i) == '"' || text.charAt(i) == '\'') && wordStart > 0
          && (text.charAt(wordStart - 1) == '/' || text.charAt(wordStart - 1) == '\\') && !text.startsWith("*/", wordStart - 2)) continue;
      if (wordLen == 10 && text.regionMatches(true, wordStart, "identified", 0, 10)) {
        // IDENTIFIED BY '...' or IDENTIFIED WITH <plugin> BY '...'
        int pos = skipSpaces(text, i);
        if (matchesWord(text, pos, "with")) {
          pos = skipSpaces(text, pos + 4);
          while (pos < len && !isSpace(text.charAt(pos)) && text.charAt(pos) != ';') {
            pos++;
          }
          pos = skipSpaces(text, pos);
        }
        if (matchesWord(text, pos, "by")) {
          pos = skipSpaces(text, pos + 2);
          if (pos < len && (text.charAt(pos) == '\'' || text.charAt(pos) == '"')) {
            literalStart = pos;
          }
        }
      } else if ((wordLen == 8 && text.regionMatches(true, wordStart, "password", 0, 8))
          || (wordLen == 6 && text.regionMatches(true, wordStart, "passwd", 0, 6))
          || (wordLen == 6 && text.regionMatches(true, wordStart, "secret", 0, 6))) {
        int pos = skipSpaces(text, i);
        if (i < len && wordStart > 0 && (text.charAt(i) == '"' || text.charAt(i) == '\'')
            && text.charAt(i) == text.charAt(wordStart - 1)) {
          // A quoted name is not SQL's keyword but JSON's member: "password": "secret"
          pos = skipSpaces(text, i + 1);
          pos = pos < len && text.charAt(pos) == ':' ? skipSpaces(text, pos + 1) : len;
        } else if (pos < len && text.charAt(pos) == '=') {
          pos = skipSpaces(text, pos + 1);
        } else if (pos < len && text.charAt(pos) == '(') {
          pos = skipSpaces(text, pos + 1);
        } else if (matchesWord(text, pos, "for")) {
          // SET PASSWORD FOR 'user'@'host' = 'secret'
          int eq = findEqualsBeforeSemicolon(text, pos + 3);
          if (eq >= 0) {
            pos = skipSpaces(text, eq + 1);
          }
        }
        if (pos < len && (text.charAt(pos) == '\'' || text.charAt(pos) == '"')) {
          literalStart = pos;
        }
      }
      if (literalStart >= 0) {
        char quote = text.charAt(literalStart);
        int literalEnd = scanSqlQuotedEnd(text, literalStart, quote);
        boolean unterminated = literalEnd < 0;
        if (unterminated) {
          // If SQL was truncated mid-literal, scrub the entire remaining prefix instead of leaking it.
          literalEnd = len;
        }
        if (literalEnd > literalStart + 1) {
          String inside = text.substring(literalStart + 1, literalEnd);
          if (!MARKER.equals(inside)) {
            if (out == null) {
              out = new StringBuilder(len + 16);
            }
            out.append(text, copied, literalStart + 1).append(MARKER);
            copied = literalEnd;
          }
          i = literalEnd < len ? literalEnd + 1 : len;
        }
      }
    }
    if (out == null) {
      return text;
    }
    return out.append(text, copied, len).toString();
  }

  /**
   * Scrubs secrets in OS command strings: secret env assignments ({@code AWS_SECRET_ACCESS_KEY=...}),
   * long/short password flags ({@code --password=...}, {@code --token ...}, {@code -p...}),
   * {@code -u user:pass}, and inline {@code Authorization:} headers. Zero allocations on clean strings.
   */
  public static String redactCommandCredentials(String text) {
    return redactCommandCredentials(text, true);
  }

  private static String redactCommandCredentials(String text, boolean allowBareShortP) {
    if (text == null || text.length() < 3) {
      return text;
    }
    if (text.indexOf('-') < 0 && text.indexOf('=') < 0 && text.indexOf(':') < 0) {
      return text;
    }
    String current = redactInlineAuthHeaders(text);
    boolean hasPasswordTool = containsPasswordFlagTool(current);
    StringBuilder out = null;
    int copied = 0;
    int len = current.length();
    int i = 0;
    boolean expectNextSecret = false;
    boolean expectUserPass = false;

    while (i < len) {
      while (i < len && isSpace(current.charAt(i))) {
        i++;
      }
      if (i >= len) {
        break;
      }
      int tokStart = i;
      int tokEnd = scanShellTokenEnd(current, tokStart);
      i = tokEnd;

      String tok = current.substring(tokStart, tokEnd);
      String replacement = null;

      if (expectNextSecret) {
        expectNextSecret = false;
        if (!tok.startsWith("-") && !isAlreadyRedactedToken(tok)) {
          replacement = redactedPreservingQuotes(tok);
        }
      } else if (expectUserPass) {
        expectUserPass = false;
        if (containsNonEmptyUserPass(tok)) {
          replacement = redactedPreservingQuotes(tok);
        }
      }

      if (replacement == null) {
        if (tok.startsWith("--")) {
          int eq = tok.indexOf('=');
          if (eq > 2) {
            String flagName = RuleIds.asciiLowerTrim(tok.substring(2, eq));
            String val = tok.substring(eq + 1);
            if (contains(SECRET_CLI_FLAGS, flagName)) {
              if (!val.isEmpty() && !isAlreadyRedactedToken(val)) {
                replacement = tok.substring(0, eq + 1) + redactedPreservingQuotes(val);
              }
            } else if ("user".equals(flagName) && containsNonEmptyUserPass(val)) {
              replacement = tok.substring(0, eq + 1) + redactedPreservingQuotes(val);
            }
          } else {
            String flagName = RuleIds.asciiLowerTrim(tok.substring(2));
            if (contains(SECRET_CLI_FLAGS, flagName)) {
              expectNextSecret = true;
            } else if ("user".equals(flagName)) {
              expectUserPass = true;
            }
          }
        } else if (tok.startsWith("-") && tok.length() >= 2) {
          String lowerTok = RuleIds.asciiLowerTrim(tok);
          if (lowerTok.equals("-p")) {
            if (hasPasswordTool) {
              expectNextSecret = true;
            }
          } else if (lowerTok.equals("-a") && hasPasswordTool && containsTool(current, "redis-cli")) {
            expectNextSecret = true;
          } else if (lowerTok.equals("-u")) {
            expectUserPass = true;
          } else if (lowerTok.startsWith("-u") && tok.length() > 2 && containsNonEmptyUserPass(tok.substring(2))) {
            replacement = tok.substring(0, 2) + redactedPreservingQuotes(tok.substring(2));
          } else if ((lowerTok.startsWith("-p=") || lowerTok.startsWith("-p:")) && tok.length() > 3) {
            String val = tok.substring(3);
            if (!isAlreadyRedactedToken(val)) {
              replacement = tok.substring(0, 3) + redactedPreservingQuotes(val);
            }
          } else if (tok.charAt(1) == 'p' && tok.length() > 2
              && (allowBareShortP || hasPasswordTool)
              && !contains(SAFE_SINGLE_DASH_P_FLAGS, lowerTok)
              && !contains(SECRET_CLI_FLAGS, lowerTok.substring(1))) {
            String val = tok.substring(2);
            if (!isAlreadyRedactedToken(val)) {
              replacement = "-p" + redactedPreservingQuotes(val);
            }
          } else {
            int eq = tok.indexOf('=');
            if (eq > 1) {
              String flagName = RuleIds.asciiLowerTrim(tok.substring(1, eq));
              String val = tok.substring(eq + 1);
              if (contains(SECRET_CLI_FLAGS, flagName) && !val.isEmpty() && !isAlreadyRedactedToken(val)) {
                replacement = tok.substring(0, eq + 1) + redactedPreservingQuotes(val);
              }
            } else {
              String flagName = lowerTok.substring(1);
              if (contains(SECRET_CLI_FLAGS, flagName)) {
                expectNextSecret = true;
              }
            }
          }
        } else {
          int eq = tok.indexOf('=');
          if (eq > 0 && eq + 1 < tok.length()) {
            String key = tok.substring(0, eq);
            String val = tok.substring(eq + 1);
            if (isSecretEnvName(key) && !isAlreadyRedactedToken(val)) {
              replacement = key + "=" + redactedPreservingQuotes(val);
            }
          }
        }
      }

      if (replacement != null && !replacement.equals(tok)) {
        if (out == null) {
          out = new StringBuilder(len + 16);
        }
        out.append(current, copied, tokStart).append(replacement);
        copied = tokEnd;
      }
    }
    if (out == null) {
      return current;
    }
    return out.append(current, copied, len).toString();
  }

  private static String redactInlineAuthHeaders(String text) {
    if (text.indexOf(':') < 0) {
      return text;
    }
    StringBuilder out = null;
    int copied = 0;
    int len = text.length();
    int i = 0;
    while (i < len) {
      if (text.regionMatches(true, i, "authorization:", 0, 14)
          && (i == 0 || !isAsciiIdent(text.charAt(i - 1)))) {
        int valStart = skipSpaces(text, i + 14);
        int schemeEnd = valStart;
        if (text.regionMatches(true, valStart, "Bearer ", 0, 7)) {
          schemeEnd = skipSpaces(text, valStart + 7);
        } else if (text.regionMatches(true, valStart, "Basic ", 0, 6)) {
          schemeEnd = skipSpaces(text, valStart + 6);
        }
        int valEnd = scanHeaderValueEnd(text, schemeEnd);
        if (valEnd > schemeEnd && !MARKER.equals(text.substring(schemeEnd, valEnd))) {
          if (out == null) {
            out = new StringBuilder(len + 16);
          }
          out.append(text, copied, schemeEnd).append(MARKER);
          copied = valEnd;
        }
        i = valEnd;
        continue;
      }
      if (text.regionMatches(true, i, "x-api-key:", 0, 10)
          && (i == 0 || !isAsciiIdent(text.charAt(i - 1)))) {
        int valStart = skipSpaces(text, i + 10);
        int valEnd = scanHeaderValueEnd(text, valStart);
        if (valEnd > valStart && !MARKER.equals(text.substring(valStart, valEnd))) {
          if (out == null) {
            out = new StringBuilder(len + 16);
          }
          out.append(text, copied, valStart).append(MARKER);
          copied = valEnd;
        }
        i = valEnd;
        continue;
      }
      i++;
    }
    if (out == null) {
      return text;
    }
    return out.append(text, copied, len).toString();
  }

  private static int scanHeaderValueEnd(String text, int start) {
    int i = start;
    int len = text.length();
    while (i < len) {
      char ch = text.charAt(i);
      if (ch == '"' || ch == '\'' || ch == '\r' || ch == '\n' || isSpace(ch)) {
        break;
      }
      i++;
    }
    return i;
  }

  private static boolean containsPasswordFlagTool(String text) {
    for (int i = 0; i < PASSWORD_FLAG_TOOLS.length; i++) {
      if (containsTool(text, PASSWORD_FLAG_TOOLS[i])) {
        return true;
      }
    }
    return false;
  }

  private static boolean containsTool(String text, String tool) {
    int tLen = tool.length();
    int len = text.length();
    for (int i = 0; i + tLen <= len; i++) {
      if (!text.regionMatches(true, i, tool, 0, tLen)) {
        continue;
      }
      boolean startOk =
          i == 0 || isSpace(text.charAt(i - 1)) || text.charAt(i - 1) == '/' || text.charAt(i - 1) == '\\'
              || text.charAt(i - 1) == ';' || text.charAt(i - 1) == '|' || text.charAt(i - 1) == '&'
              || text.charAt(i - 1) == '"' || text.charAt(i - 1) == '\'';
      int after = i + tLen;
      boolean endOk =
          after == len || isSpace(text.charAt(after)) || text.charAt(after) == '.'
              || text.charAt(after) == '"' || text.charAt(after) == '\'';
      if (startOk && endOk) {
        return true;
      }
    }
    return false;
  }

  private static boolean isSecretEnvName(String key) {
    if (key.isEmpty()) {
      return false;
    }
    for (int i = 0; i < key.length(); i++) {
      char ch = key.charAt(i);
      if (!isAsciiIdent(ch)) {
        return false;
      }
    }
    String lower = RuleIds.asciiLowerTrim(key);
    if (contains(SECRET_ENV_EXACT, lower)) {
      return true;
    }
    for (int i = 0; i < SECRET_ENV_SUFFIXES.length; i++) {
      if (lower.endsWith(SECRET_ENV_SUFFIXES[i])) {
        return true;
      }
    }
    return false;
  }

  private static boolean containsNonEmptyUserPass(String raw) {
    String unwrapped = unwrapQuotes(raw);
    if (MARKER.equals(unwrapped)) {
      return false;
    }
    int colon = unwrapped.indexOf(':');
    return colon > 0 && colon + 1 < unwrapped.length() && unwrapped.indexOf("://") < 0;
  }

  private static boolean isAlreadyRedactedToken(String tok) {
    return MARKER.equals(unwrapQuotes(tok));
  }

  private static String unwrapQuotes(String tok) {
    if (tok.length() >= 2) {
      char first = tok.charAt(0);
      char last = tok.charAt(tok.length() - 1);
      if ((first == '\'' && last == '\'') || (first == '"' && last == '"')) {
        return tok.substring(1, tok.length() - 1);
      }
    }
    return tok;
  }

  private static String redactedPreservingQuotes(String tok) {
    if (tok.length() >= 2) {
      char first = tok.charAt(0);
      char last = tok.charAt(tok.length() - 1);
      if ((first == '\'' && last == '\'') || (first == '"' && last == '"')) {
        return first + MARKER + last;
      }
    }
    return MARKER;
  }

  private static int scanShellTokenEnd(String text, int start) {
    int i = start;
    int len = text.length();
    char quote = 0;
    while (i < len) {
      char ch = text.charAt(i);
      if (quote != 0) {
        if (ch == '\\' && quote == '"' && i + 1 < len) {
          i += 2;
          continue;
        }
        if (ch == quote) {
          quote = 0;
        }
        i++;
        continue;
      }
      if (isSpace(ch)) {
        break;
      }
      if (ch == '\'' || ch == '"') {
        quote = ch;
      }
      i++;
    }
    return i;
  }

  private static int scanSqlQuotedEnd(String text, int openIndex, char quote) {
    int i = openIndex + 1;
    int len = text.length();
    while (i < len) {
      char ch = text.charAt(i);
      if (ch == '\\' && i + 1 < len) {
        i += 2;
        continue;
      }
      if (ch == quote) {
        if (i + 1 < len && text.charAt(i + 1) == quote) {
          i += 2;
          continue;
        }
        return i;
      }
      i++;
    }
    return -1;
  }

  private static int findEqualsBeforeSemicolon(String text, int from) {
    int len = text.length();
    for (int i = from; i < len; i++) {
      char ch = text.charAt(i);
      if (ch == '=') {
        return i;
      }
      if (ch == ';') {
        return -1;
      }
    }
    return -1;
  }

  private static boolean matchesWord(String text, int pos, String word) {
    int wLen = word.length();
    if (pos + wLen > text.length()) {
      return false;
    }
    if (!text.regionMatches(true, pos, word, 0, wLen)) {
      return false;
    }
    int after = pos + wLen;
    return after == text.length() || !isAsciiIdent(text.charAt(after));
  }

  private static int skipSpaces(String text, int pos) {
    int len = text.length();
    while (pos < len && isSpace(text.charAt(pos))) {
      pos++;
    }
    return pos;
  }

  private static boolean isSpace(char ch) {
    return ch <= ' ';
  }

  private static boolean isBlank(String value) {
    for (int i = 0; i < value.length(); i++) {
      if (value.charAt(i) > ' ') {
        return false;
      }
    }
    return true;
  }

  private static boolean isAsciiLetter(char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
  }

  private static boolean isAsciiIdent(char ch) {
    return isAsciiLetter(ch) || (ch >= '0' && ch <= '9') || ch == '_';
  }

  private static boolean contains(String[] values, String target) {
    for (int i = 0; i < values.length; i++) {
      if (values[i].equals(target)) {
        return true;
      }
    }
    return false;
  }
}

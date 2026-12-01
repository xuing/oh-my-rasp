package io.ohmyrasp.agent.semantic;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Sub-microsecond, zero-regex suspicious pre-filter across all 11 semantic entry points.
 *
 * <p>Allocates nothing when no signal fires (returns {@code null}). Designed to pass borderline,
 * obfuscated, or novel attack candidates to the daemon semantic broker while skipping clean
 * business traffic at near-zero cost. Plain Java 8 with zero {@code invokedynamic}.
 */
public final class SuspiciousPrefilter {
  private SuspiciousPrefilter() {}

  /**
   * Scans the sink payload and request context for suspicious indicators relevant to {@code
   * hookIndex}. Returns {@code null} when clean, or a non-empty list of short signal tags.
   */
  public static List<String> detect(
      int hookIndex,
      String sinkPayload,
      String uri,
      String query,
      Map<String, String> parameters) {
    List<String> signals = null;
    String payload = sinkPayload == null ? "" : sinkPayload;
    switch (hookIndex) {
      case SemanticConfig.HOOK_SQL:
        signals = scanSql(payload, query, parameters);
        break;
      case SemanticConfig.HOOK_COMMAND:
        signals = scanCommand(payload, parameters);
        break;
      case SemanticConfig.HOOK_DESERIALIZATION:
        signals = scanDeserialization(payload);
        break;
      case SemanticConfig.HOOK_EXPRESSION:
        signals = scanExpression(payload);
        break;
      case SemanticConfig.HOOK_FILEUPLOAD:
        signals = scanFileUpload(payload);
        break;
      case SemanticConfig.HOOK_JNDI:
        signals = scanJndi(payload);
        break;
      case SemanticConfig.HOOK_READFILE:
        signals = scanReadFile(payload);
        break;
      case SemanticConfig.HOOK_WRITEFILE:
        signals = scanWriteFile(payload);
        break;
      case SemanticConfig.HOOK_SSRF:
        signals = scanSsrf(payload);
        break;
      case SemanticConfig.HOOK_XXE:
        signals = scanXxe(payload);
        break;
      case SemanticConfig.HOOK_REQUEST:
        signals = scanRequest(payload, uri, query, parameters);
        break;
      default:
        break;
    }
    return signals;
  }

  private static List<String> scanSql(
      String sql, String query, Map<String, String> parameters) {
    List<String> s = null;
    if (sql.isEmpty()) {
      return null;
    }
    if (sql.indexOf("--") >= 0 || sql.indexOf("/*") >= 0 || sql.indexOf('#') >= 0) {
      s = add(s, "sql_comment");
    }
    if (sql.indexOf(';') >= 0) {
      s = add(s, "sql_stacked_query");
    }
    if (containsAscii(sql, "union") && containsAscii(sql, "select")) {
      s = add(s, "sql_union_select");
    }
    if (containsAscii(sql, " or 1=1")
        || containsAscii(sql, " or '1'='1")
        || containsAscii(sql, " or \"1\"=\"1")
        || containsAscii(sql, "' or '")
        || containsAscii(sql, " or true")
        || containsAscii(sql, "1=1--")) {
      s = add(s, "sql_tautology");
    }
    if (containsAscii(sql, "sleep(")
        || containsAscii(sql, "pg_sleep(")
        || containsAscii(sql, "benchmark(")
        || containsAscii(sql, "waitfor delay")
        || containsAscii(sql, "extractvalue(")
        || containsAscii(sql, "updatexml(")
        || containsAscii(sql, "load_file(")
        || containsAscii(sql, "into outfile")
        || containsAscii(sql, "information_schema")) {
      s = add(s, "sql_injection_function");
    }
    if (s == null && hasMetacharInputEcho(sql, parameters, "'\";")) {
      s = add(s, "sql_param_meta_echo");
    }
    if (s == null && query != null && !query.isEmpty()
        && (containsAscii(query, "union") || containsAscii(query, "sleep(") || containsAscii(query, "%27"))) {
      s = add(s, "sql_suspicious_query");
    }
    return s;
  }

  private static List<String> scanCommand(String cmd, Map<String, String> parameters) {
    List<String> s = null;
    if (cmd.isEmpty()) {
      return null;
    }
    if (cmd.indexOf(';') >= 0
        || cmd.indexOf('|') >= 0
        || cmd.indexOf('`') >= 0
        || cmd.indexOf("$(") >= 0
        || cmd.indexOf("&&") >= 0
        || cmd.indexOf('\n') >= 0) {
      s = add(s, "cmd_shell_meta");
    }
    if (containsAscii(cmd, "sh -c")
        || containsAscii(cmd, "bash -i")
        || containsAscii(cmd, "cmd /c")
        || containsAscii(cmd, "cmd.exe")
        || containsAscii(cmd, "powershell")
        || containsAscii(cmd, "/dev/tcp/")
        || containsAscii(cmd, "curl ")
        || containsAscii(cmd, "wget ")
        || containsAscii(cmd, "nc ")
        || containsAscii(cmd, "ncat")
        || containsAscii(cmd, "python -c")
        || containsAscii(cmd, "perl -e")
        || containsAscii(cmd, "base64 -d")
        || containsAscii(cmd, "chmod +x")) {
      s = add(s, "cmd_suspicious_binary");
    }
    if (s == null && hasUserInputEcho(cmd, parameters, 4)) {
      s = add(s, "cmd_param_echo");
    }
    return s;
  }

  private static List<String> scanDeserialization(String payload) {
    List<String> s = null;
    if (payload.isEmpty()) {
      return null;
    }
    if (containsAscii(payload, "commons.collections")
        || containsAscii(payload, "springframework.beans")
        || containsAscii(payload, "com.sun.rowset")
        || containsAscii(payload, "org.apache.xalan")
        || containsAscii(payload, "processbuilder")
        || containsAscii(payload, "javax.script")
        || containsAscii(payload, "codehaus.groovy")
        || containsAscii(payload, "urlclassloader")
        || containsAscii(payload, "xmldecoder")
        || containsAscii(payload, "bsh.")
        || containsAscii(payload, "clojure.")
        || containsAscii(payload, "org.hibernate")
        || containsAscii(payload, "com.alibaba.fastjson")
        || containsAscii(payload, "rO0AB")
        || containsAscii(payload, "aced0005")) {
      s = add(s, "deser_gadget_indicator");
    }
    return s;
  }

  private static List<String> scanExpression(String expr) {
    List<String> s = null;
    if (expr.isEmpty()) {
      return null;
    }
    if (expr.indexOf("${") >= 0
        || expr.indexOf("#{") >= 0
        || expr.indexOf("%{") >= 0
        || expr.indexOf("*{") >= 0) {
      s = add(s, "expr_template_syntax");
    }
    if (containsAscii(expr, "t(java.")
        || containsAscii(expr, "getruntime")
        || containsAscii(expr, "processbuilder")
        || containsAscii(expr, "getclass()")
        || containsAscii(expr, "class.forname")
        || containsAscii(expr, "scriptengine")
        || containsAscii(expr, "classloader")
        || containsAscii(expr, "new java.")
        || containsAscii(expr, "invoke(")
        || containsAscii(expr, "exec(")) {
      s = add(s, "expr_rce_primitive");
    }
    return s;
  }

  private static List<String> scanFileUpload(String payload) {
    List<String> s = null;
    if (payload.isEmpty()) {
      return null;
    }
    if (containsAscii(payload, "../")
        || containsAscii(payload, "..\\")
        || payload.indexOf('\0') >= 0
        || containsAscii(payload, "%00")) {
      s = add(s, "upload_path_escape");
    }
    if (containsAscii(payload, ".jsp")
        || containsAscii(payload, ".jspx")
        || containsAscii(payload, ".php")
        || containsAscii(payload, ".phtml")
        || containsAscii(payload, ".asp")
        || containsAscii(payload, ".war")
        || containsAscii(payload, ".jar")
        || containsAscii(payload, ".class")
        || containsAscii(payload, ".sh")
        || containsAscii(payload, ".exe")
        || containsAscii(payload, ".shtml")
        || containsAscii(payload, ".svg")) {
      s = add(s, "upload_executable_ext");
    }
    if (containsAscii(payload, "<%")
        || containsAscii(payload, "<?php")
        || containsAscii(payload, "runtime.getruntime")
        || containsAscii(payload, "processbuilder")) {
      s = add(s, "upload_webshell_marker");
    }
    return s;
  }

  private static List<String> scanJndi(String lookup) {
    List<String> s = null;
    if (lookup.isEmpty()) {
      return null;
    }
    if (containsAscii(lookup, "ldap://")
        || containsAscii(lookup, "ldaps://")
        || containsAscii(lookup, "rmi://")
        || containsAscii(lookup, "dns://")
        || containsAscii(lookup, "iiop://")
        || containsAscii(lookup, "corba://")
        || containsAscii(lookup, "nds://")
        || containsAscii(lookup, "http://")
        || containsAscii(lookup, "https://")) {
      s = add(s, "jndi_remote_scheme");
    }
    if (containsAscii(lookup, "${jndi:")
        || containsAscii(lookup, "${lower:")
        || containsAscii(lookup, "${upper:")) {
      s = add(s, "jndi_interpolation");
    }
    return s;
  }

  private static List<String> scanReadFile(String path) {
    List<String> s = null;
    if (path.isEmpty()) {
      return null;
    }
    if (containsAscii(path, "../")
        || containsAscii(path, "..\\")
        || containsAscii(path, "%2e%2e")
        || path.indexOf('\0') >= 0) {
      s = add(s, "readfile_traversal");
    }
    if (containsAscii(path, "/etc/passwd")
        || containsAscii(path, "/etc/shadow")
        || containsAscii(path, "/proc/self")
        || containsAscii(path, "/.ssh/")
        || containsAscii(path, "id_rsa")
        || containsAscii(path, "web-inf/")
        || containsAscii(path, "application.properties")
        || containsAscii(path, "application.yml")
        || containsAscii(path, "/.env")
        || containsAscii(path, ".aws/credentials")
        || containsAscii(path, "/.git/")
        || containsAscii(path, "win.ini")) {
      s = add(s, "readfile_sensitive_target");
    }
    return s;
  }

  private static List<String> scanWriteFile(String path) {
    List<String> s = null;
    if (path.isEmpty()) {
      return null;
    }
    if (containsAscii(path, "../")
        || containsAscii(path, "..\\")
        || path.indexOf('\0') >= 0) {
      s = add(s, "writefile_traversal");
    }
    if (containsAscii(path, ".jsp")
        || containsAscii(path, ".jspx")
        || containsAscii(path, ".war")
        || containsAscii(path, ".class")
        || containsAscii(path, ".sh")
        || containsAscii(path, ".php")
        || containsAscii(path, "authorized_keys")
        || containsAscii(path, "/etc/cron")
        || containsAscii(path, "web-inf/")
        || containsAscii(path, "webapps/")) {
      s = add(s, "writefile_dangerous_target");
    }
    return s;
  }

  private static List<String> scanSsrf(String target) {
    List<String> s = null;
    if (target.isEmpty()) {
      return null;
    }
    if (containsAscii(target, "169.254.169.254")
        || containsAscii(target, "169.254.170.2")
        || containsAscii(target, "metadata.google.internal")
        || containsAscii(target, "100.100.100.200")) {
      s = add(s, "ssrf_cloud_metadata");
    }
    if (containsAscii(target, "127.")
        || containsAscii(target, "localhost")
        || containsAscii(target, "0.0.0.0")
        || containsAscii(target, "[::1]")
        || containsAscii(target, "0x7f")
        || containsAscii(target, "2130706433")
        || containsAscii(target, "://10.")
        || containsAscii(target, "://192.168.")
        || containsAscii(target, "://172.16.")
        || containsAscii(target, "://172.17.")
        || containsAscii(target, "://172.18.")
        || containsAscii(target, "://172.19.")
        || containsAscii(target, "://172.2")
        || containsAscii(target, "://172.30.")
        || containsAscii(target, "://172.31.")) {
      s = add(s, "ssrf_internal_host");
    }
    if (containsAscii(target, "file://")
        || containsAscii(target, "gopher://")
        || containsAscii(target, "dict://")
        || containsAscii(target, "ftp://")
        || containsAscii(target, "jar://")
        || containsAscii(target, "netdoc://")) {
      s = add(s, "ssrf_dangerous_scheme");
    }
    int scheme = target.indexOf("://");
    if (scheme > 0) {
      int slash = target.indexOf('/', scheme + 3);
      int authEnd = slash < 0 ? target.length() : slash;
      int at = target.indexOf('@', scheme + 3);
      if (at >= 0 && at < authEnd) {
        s = add(s, "ssrf_userinfo_confusion");
      }
    }
    return s;
  }

  private static List<String> scanXxe(String payload) {
    List<String> s = null;
    if (payload.isEmpty()) {
      return null;
    }
    if (containsAscii(payload, "<!doctype") || containsAscii(payload, "<!entity")) {
      s = add(s, "xxe_dtd_entity");
    }
    if (containsAscii(payload, "file://")
        || containsAscii(payload, "php://")
        || containsAscii(payload, "expect://")
        || containsAscii(payload, "gopher://")
        || containsAscii(payload, "http://")
        || containsAscii(payload, "https://")
        || containsAscii(payload, "system ")) {
      s = add(s, "xxe_external_resource");
    }
    return s;
  }

  private static List<String> scanRequest(
      String payload, String uri, String query, Map<String, String> parameters) {
    List<String> s = null;
    String[] fields = new String[] {payload, uri, query};
    for (int i = 0; i < fields.length; i++) {
      String f = fields[i];
      if (f == null || f.isEmpty()) {
        continue;
      }
      if (containsAscii(f, "${jndi:") || containsAscii(f, "${lower:")) {
        s = addUnique(s, "req_jndi_payload");
      }
      if (containsAscii(f, "class.module.classloader")
          || containsAscii(f, "t(java.lang.runtime)")
          || containsAscii(f, "ognl")
          || containsAscii(f, "processbuilder")) {
        s = addUnique(s, "req_rce_gadget");
      }
      if (containsAscii(f, "../") || containsAscii(f, "%2e%2e") || containsAscii(f, "..%2f")) {
        s = addUnique(s, "req_path_traversal");
      }
      if (containsAscii(f, "union select")
          || containsAscii(f, "union+select")
          || containsAscii(f, "1=1--")
          || containsAscii(f, "<script")
          || containsAscii(f, "169.254.169.254")) {
        s = addUnique(s, "req_exploit_signature");
      }
      if (f.indexOf('\r') >= 0 || f.indexOf('\n') >= 0) {
        s = addUnique(s, "req_crlf");
      }
    }
    if (s == null && parameters != null && !parameters.isEmpty()) {
      for (Map.Entry<String, String> e : parameters.entrySet()) {
        String v = e.getValue();
        if (v == null || v.isEmpty()) {
          continue;
        }
        if (containsAscii(v, "${jndi:")
            || containsAscii(v, "class.module.classloader")
            || containsAscii(v, "t(java.lang.runtime)")
            || containsAscii(v, "union select")
            || containsAscii(v, "<script")
            || containsAscii(v, "../")) {
          s = addUnique(s, "req_param_payload");
          break;
        }
      }
    }
    return s;
  }

  private static boolean hasMetacharInputEcho(
      String sink, Map<String, String> parameters, String metaChars) {
    if (parameters == null || parameters.isEmpty()) {
      return false;
    }
    for (Map.Entry<String, String> e : parameters.entrySet()) {
      String v = e.getValue();
      if (v == null || v.length() < 3) {
        continue;
      }
      boolean hasMeta = false;
      for (int i = 0; i < metaChars.length(); i++) {
        if (v.indexOf(metaChars.charAt(i)) >= 0) {
          hasMeta = true;
          break;
        }
      }
      if (hasMeta && sink.indexOf(v) >= 0) {
        return true;
      }
    }
    return false;
  }

  private static boolean hasUserInputEcho(
      String sink, Map<String, String> parameters, int minLen) {
    if (parameters == null || parameters.isEmpty()) {
      return false;
    }
    for (Map.Entry<String, String> e : parameters.entrySet()) {
      String v = e.getValue();
      if (v != null && v.length() >= minLen && sink.indexOf(v) >= 0) {
        return true;
      }
    }
    return false;
  }

  /** Zero-allocation ASCII case-insensitive substring search (needle must be lowercase ASCII). */
  static boolean containsAscii(String haystack, String needleLower) {
    int hLen = haystack.length();
    int nLen = needleLower.length();
    if (nLen == 0) {
      return true;
    }
    if (nLen > hLen) {
      return false;
    }
    int max = hLen - nLen;
    char first = needleLower.charAt(0);
    for (int i = 0; i <= max; i++) {
      if (toLowerAscii(haystack.charAt(i)) != first) {
        continue;
      }
      int j = 1;
      while (j < nLen && toLowerAscii(haystack.charAt(i + j)) == needleLower.charAt(j)) {
        j++;
      }
      if (j == nLen) {
        return true;
      }
    }
    return false;
  }

  private static char toLowerAscii(char c) {
    return (c >= 'A' && c <= 'Z') ? (char) (c + 32) : c;
  }

  private static List<String> add(List<String> list, String tag) {
    List<String> out = list == null ? new ArrayList<String>(4) : list;
    out.add(tag);
    return out;
  }

  private static List<String> addUnique(List<String> list, String tag) {
    List<String> out = list == null ? new ArrayList<String>(4) : list;
    if (!out.contains(tag)) {
      out.add(tag);
    }
    return out;
  }
}

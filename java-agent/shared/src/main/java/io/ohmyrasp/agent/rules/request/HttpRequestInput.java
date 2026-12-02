package io.ohmyrasp.agent.rules.request;

import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Plain Java 8 immutable HTTP request snapshot shared across primary and backport request
 * classifiers. Zero {@code invokedynamic}.
 */
public final class HttpRequestInput implements HttpRequestView {
  private final String method;
  private final String uri;
  private final String query;
  private final Map<String, List<String>> parameters;
  private final Map<String, String> headers;
  private final String body;

  public HttpRequestInput(
      String method,
      String uri,
      String query,
      Map<String, List<String>> parameters,
      Map<String, String> headers,
      String body) {
    this.method = method == null ? "" : method;
    this.uri = uri == null ? "" : uri;
    this.query = query == null ? "" : query;
    this.parameters = parameters == null ? Collections.<String, List<String>>emptyMap() : parameters;
    this.headers = headers == null ? Collections.<String, String>emptyMap() : headers;
    this.body = body == null ? "" : body;
  }

  public String method() {
    return method;
  }

  public String uri() {
    return uri;
  }

  public String query() {
    return query;
  }

  public Map<String, List<String>> parameters() {
    return parameters;
  }

  public Map<String, String> headers() {
    return headers;
  }

  public String body() {
    return body;
  }

  public boolean active() {
    return method.length() > 0 || uri.length() > 0;
  }

  public String header(String name) { return headerValue(name); }

  public String headerValue(String name) {
    if (name == null || headers.isEmpty()) {
      return "";
    }
    String lower = name.toLowerCase(Locale.ROOT);
    String direct = headers.get(lower);
    if (direct != null) {
      return direct;
    }
    for (Map.Entry<String, String> entry : headers.entrySet()) {
      if (entry.getKey() != null && entry.getKey().equalsIgnoreCase(lower)) {
        return entry.getValue() == null ? "" : entry.getValue();
      }
    }
    return "";
  }
}

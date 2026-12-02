package io.ohmyrasp.agent.rules.request;

import java.util.List;
import java.util.Map;

/** Request fields available to admission rules on every agent line. */
public interface HttpRequestView {
  boolean active();
  String method();
  String uri();
  String query();
  String body();
  String headerValue(String name);
  Map<String, String> headers();
  Map<String, List<String>> parameters();
}

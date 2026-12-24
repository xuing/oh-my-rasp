package io.ohmyrasp.agent.rules.request;

import java.util.List;
import java.util.Map;

/** The fields of a request that the request rules read. */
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

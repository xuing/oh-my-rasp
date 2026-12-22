package io.ohmyrasp.agent.http;

import io.ohmyrasp.agent.util.WeakOwners;

/**
 * The container requests that have answered the application's call for parameters on this thread. The container has
 * parsed the form of such a request, so the agent can ask it again without taking the body from the application.
 *
 * <p>A filter often reads the form before the first servlet dispatch, and the application may answer from there. No
 * dispatch then ends that could forget the request, and containers use one request object for many requests. So each
 * one is kept with what the client asked for, and counts for that only.
 */
final class AnsweredRequests {
  private static final String[] FORWARDED_URI = {
      "javax.servlet.forward.request_uri", "jakarta.servlet.forward.request_uri"};

  private final ThreadLocal<WeakOwners<String>> answered = new ThreadLocal<WeakOwners<String>>();

  /** An accessor of {@code receiver} returned normally. A wrapper's own answer says nothing about the container. */
  void add(Object receiver) {
    if (MultipartFilename.rootRequest(receiver) != receiver) return;
    WeakOwners<String> requests = answered.get();
    if (requests == null) {
      requests = new WeakOwners<String>();
      answered.set(requests);
    }
    requests.put(receiver, asked(receiver));
  }

  boolean contains(Object container) {
    WeakOwners<String> requests = answered.get();
    String known = requests == null ? null : requests.get(container);
    return known != null && known.equals(asked(container));
  }

  void clear() {
    answered.remove();
  }

  /** The method and URI the client sent. A forward gives some containers' request the target's URI instead. */
  private static String asked(Object request) {
    Object uri = null;
    for (int i = 0; uri == null && i < FORWARDED_URI.length; i++) {
      uri = call(request, "getAttribute", FORWARDED_URI[i]);
    }
    return call(request, "getMethod") + " " + (uri == null ? call(request, "getRequestURI") : uri);
  }

  private static Object call(Object request, String method, String... arguments) {
    try {
      Class<?>[] types = new Class<?>[arguments.length];
      java.util.Arrays.fill(types, String.class);
      return ServletContracts.of(request).getMethod(method, types).invoke(request, (Object[]) arguments);
    } catch (Throwable unavailable) {
      return null;
    }
  }
}

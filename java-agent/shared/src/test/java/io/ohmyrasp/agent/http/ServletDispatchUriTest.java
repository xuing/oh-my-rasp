package io.ohmyrasp.agent.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.Test;

class ServletDispatchUriTest {
  @Test
  void servletOverloadsShareAnObservationButRedispatchesAndOtherReceiversDoNot() {
    ServletDispatchScope<String, Object> scope =
        new ServletDispatchScope<>(new ThreadLocal<>(), new ThreadLocal<>(), new ThreadLocal<>());
    Object request = new Object();
    Object other = new Object();
    scope.enter(request, true);
    assertNull(scope.observedUri(request));
    scope.rememberUri(request, "/original");
    scope.enter(request, false);
    assertEquals("/original", scope.observedUri(request));
    scope.rememberUri(other, "/other");
    assertNull(scope.observedUri(other));
    scope.enter(request, true);
    assertNull(scope.observedUri(request));
    scope.rememberUri(request, "/forward");
    scope.enter(request, false);
    assertEquals("/forward", scope.observedUri(request));
    scope.rememberUri(request, "/observed-inside-typed");
    scope.exit();
    assertEquals("/observed-inside-typed", scope.observedUri(request));
    scope.exit();
    assertEquals("/original", scope.observedUri(request));
    scope.exit();
    scope.exit();
    assertNull(scope.observedUri(request));
  }
}

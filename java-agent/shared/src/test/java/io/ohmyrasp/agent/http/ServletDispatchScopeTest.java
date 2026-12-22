package io.ohmyrasp.agent.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletRequestWrapper;
import org.junit.jupiter.api.Test;

final class ServletDispatchScopeTest {
  private final ServletDispatchScope<Object, Object> scope = new ServletDispatchScope<Object, Object>(
      new ThreadLocal<Object>(), new ThreadLocal<Object>(), new ThreadLocal<Object>());

  @Test
  void nestedDispatchOwnsItsAccessorsEvenWhenTheOuterGetterHasNotReturned() {
    Object outer = new Object();
    Object inner = new Object();
    Object delegate = new Object();
    scope.enter(outer);
    try {
      assertSame(outer, scope.beginParameterAccess(outer));
      assertSame(delegate, scope.beginParameterAccess(delegate));
      scope.enterContainer(inner);
      try {
        assertSame(inner, scope.beginParameterAccess(inner));
        assertEquals(Collections.singletonList(inner), scope.endParameterAccess(true, null, null).receivers);
      } finally {
        scope.exit();
      }
      assertNull(scope.endParameterAccess(true, null, null));
      assertEquals(Arrays.asList(outer, delegate), scope.endParameterAccess(true, null, null).receivers);
      assertNull(scope.endParameterAccess(false, null, null));
    } finally {
      scope.exit();
    }
  }

  @Test
  void onlyAnObservedEntryResultCanSupplyAnotherWrappersReturn() {
    Object entry = new Object();
    Object wrapper = new Object();
    java.util.Map<?, ?> fields = Collections.singletonMap("title", "weekly");
    scope.enterContainer(entry);
    try {
      scope.beginParameterAccess(wrapper);
      scope.beginParameterAccess(entry);
      assertNull(scope.endParameterAccess(true, entry, fields));
      ServletDispatchScope.ParameterAccess access = scope.endParameterAccess(true, wrapper, Collections.emptyMap());
      assertSame(fields, access.returnedFor(entry));
      assertNull(access.returnedFor(wrapper));
      scope.beginParameterAccess(entry);
      assertNull(scope.endParameterAccess(true, entry, null));
      scope.beginParameterAccess(wrapper);
      scope.beginParameterAccess(entry);
      assertNull(scope.endParameterAccess(true, entry, fields));
      assertNull(scope.endParameterAccess(false, null, null));
      scope.beginParameterAccess(wrapper);
      assertNull(scope.endParameterAccess(true, wrapper, fields).returnedFor(entry));
    } finally {
      scope.exit();
    }
  }

  @Test
  void anExceptionalReturnDropsReceiversAndTheAgentGuardIsLocalToItsDispatch() {
    Object request = new Object();
    Object other = new Object();
    scope.enter(request);
    try {
      scope.beginParameterAccess(request);
      assertNull(scope.endParameterAccess(false, null, null));
      assertSame(other, scope.beginParameterAccess(other));
      assertEquals(Collections.singletonList(other), scope.endParameterAccess(true, null, null).receivers);
      scope.adoptingParameters(true);
      assertNull(scope.beginParameterAccess(request));
      scope.enter(other);
      try {
        assertFalse(scope.adoptingParameters());
        assertSame(other, scope.beginParameterAccess(other));
        assertEquals(Collections.singletonList(other), scope.endParameterAccess(true, null, null).receivers);
      } finally {
        scope.exit();
      }
      assertTrue(scope.adoptingParameters());
    } finally {
      scope.exit();
    }
    assertFalse(scope.adoptingParameters());
    assertNull(scope.endParameterAccess(true, null, null));
  }

  @Test
  void aFormIsLeftUnreadUntilItsContainerHasAnsweredTheApplication() {
    HttpServletRequest container = request("/orders", new HashMap<String, Object>());
    HttpServletRequest wrapper = new HttpServletRequestWrapper(container);
    assertTrue(scope.formUnread(container));
    assertTrue(scope.formUnread(wrapper));

    // A wrapper that answers from fields of its own has not made the container parse anything.
    scope.parametersAnswered(wrapper);
    assertTrue(scope.formUnread(wrapper));

    // A filter asks before the first dispatch; every dispatch of the request then knows it, a nested one too.
    assertSame(container, scope.beginParameterAccess(container));
    scope.parametersAnswered(container);
    assertNull(scope.endParameterAccess(true, null, null));
    scope.enter(wrapper);
    assertFalse(scope.formUnread(wrapper));
    scope.enter(new HttpServletRequestWrapper(wrapper));
    assertFalse(scope.formUnread(new HttpServletRequestWrapper(wrapper)));
    scope.exit();
    scope.exit();
    assertTrue(scope.formUnread(container), "the request is over");
  }

  @Test
  void aRequestObjectUsedAgainIsAnotherRequestAndAForwardedOneIsNot() {
    String[] uri = {"/login"};
    Map<String, Object> attributes = new HashMap<String, Object>();
    HttpServletRequest container = request(uri, attributes);
    scope.parametersAnswered(container);

    uri[0] = "/view.jsp";
    attributes.put("javax.servlet.forward.request_uri", "/login");
    assertFalse(scope.formUnread(container));

    attributes.clear();
    uri[0] = "/upload";
    assertTrue(scope.formUnread(container));
  }

  @Test
  void aFormIsReadAtOnceWhereTheAgentCannotSeeItAskedFor() {
    // The container's class takes the servlet interface from another one, so its accessors are not rewritten.
    HttpServletRequest indirect = (HttpServletRequest) Proxy.newProxyInstance(
        getClass().getClassLoader(), new Class<?>[] {ContainerRequest.class}, (proxy, method, arguments) -> null);
    assertFalse(scope.formUnread(indirect));
    assertFalse(scope.formUnread(new HttpServletRequestWrapper(indirect)));
  }

  interface ContainerRequest extends HttpServletRequest {}

  private static HttpServletRequest request(String uri, Map<String, Object> attributes) {
    return request(new String[] {uri}, attributes);
  }

  private static HttpServletRequest request(String[] uri, Map<String, Object> attributes) {
    return (HttpServletRequest) Proxy.newProxyInstance(ServletDispatchScopeTest.class.getClassLoader(),
        new Class<?>[] {HttpServletRequest.class}, (proxy, method, arguments) -> {
          switch (method.getName()) {
            case "getMethod": return "POST";
            case "getRequestURI": return uri[0];
            case "getAttribute": return attributes.get(arguments[0]);
            default: return null;
          }
        });
  }
}

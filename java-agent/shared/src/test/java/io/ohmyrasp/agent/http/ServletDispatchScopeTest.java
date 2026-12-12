package io.ohmyrasp.agent.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.Collections;
import org.junit.jupiter.api.Test;

final class ServletDispatchScopeTest {
  private final ServletDispatchScope<Object, Object> scope = new ServletDispatchScope<Object, Object>(
      new ThreadLocal<Object>(), new ThreadLocal<Object>(), new ThreadLocal<Object>());

  @Test
  void nestedDispatchOwnsItsAccessorsEvenWhenTheOuterGetterHasNotReturned() {
    Object outer = new Object();
    Object inner = new Object();
    Object delegate = new Object();
    assertNull(scope.beginParameterAccess(outer));
    scope.enter(outer);
    try {
      assertSame(outer, scope.beginParameterAccess(outer));
      assertSame(delegate, scope.beginParameterAccess(delegate));
      scope.enterContainer(inner);
      try {
        assertTrue(scope.ownsParameters(inner));
        assertFalse(scope.ownsParameters(outer));
        assertSame(inner, scope.beginParameterAccess(inner));
        assertEquals(Collections.singletonList(inner), scope.endParameterAccess(true));
      } finally {
        scope.exit();
      }
      assertNull(scope.endParameterAccess(true));
      assertEquals(Arrays.asList(outer, delegate), scope.endParameterAccess(true));
      assertNull(scope.endParameterAccess(false));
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
      assertNull(scope.endParameterAccess(false));
      assertSame(other, scope.beginParameterAccess(other));
      assertEquals(Collections.singletonList(other), scope.endParameterAccess(true));
      scope.adoptingParameters(true);
      assertNull(scope.beginParameterAccess(request));
      scope.enter(other);
      try {
        assertFalse(scope.adoptingParameters());
        assertSame(other, scope.beginParameterAccess(other));
        assertEquals(Collections.singletonList(other), scope.endParameterAccess(true));
      } finally {
        scope.exit();
      }
      assertTrue(scope.adoptingParameters());
    } finally {
      scope.exit();
    }
    assertFalse(scope.adoptingParameters());
    assertNull(scope.endParameterAccess(true));
  }
}

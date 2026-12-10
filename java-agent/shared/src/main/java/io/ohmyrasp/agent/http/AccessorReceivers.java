package io.ohmyrasp.agent.http;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;

/**
 * The receivers of the parameter-accessor calls of one outermost accessor call. An adoption of deferred body
 * parameters happens only for an accessor call connected to the request the entry hook saved: otherwise an
 * application touching an unrelated request object (a mock, a synthetic wrapper) would make the container parse
 * and consume the real body. Connection is by identity or by the wrapping chain of the servlet request wrappers.
 */
public final class AccessorReceivers {
  private static final int MAX_RECEIVERS = 64;
  private static final int MAX_WRAP_STEPS = 16;

  private AccessorReceivers() {}

  /** One instrumented accessor entry happened on this receiver. */
  public static void record(List<Object> receivers, Object receiver) {
    if (receiver == null || receivers.size() >= MAX_RECEIVERS) {
      return;
    }
    for (int i = 0; i < receivers.size(); i++) {
      if (receivers.get(i) == receiver) {
        return;
      }
    }
    receivers.add(receiver);
  }

  /** A fresh per-thread receiver list. */
  public static List<Object> newList() {
    return new ArrayList<Object>(4);
  }

  /**
   * Whether the entry request is connected to one of the recorded receivers: it is one of them, or one of them
   * wraps it, or it wraps one of them. Any reflection failure means not connected.
   */
  public static boolean connected(List<Object> receivers, Object entryRequest) {
    if (entryRequest == null) {
      return false;
    }
    for (int i = 0; i < receivers.size(); i++) {
      Object receiver = receivers.get(i);
      if (receiver == entryRequest || wraps(receiver, entryRequest) || wraps(entryRequest, receiver)) {
        return true;
      }
    }
    return false;
  }

  /** Whether wrapper reaches target following the getRequest() chain of the servlet request wrappers. */
  private static boolean wraps(Object wrapper, Object target) {
    Object current = wrapper;
    for (int step = 0; step < MAX_WRAP_STEPS; step++) {
      if (current == null) {
        return false;
      }
      if (current == target) {
        return true;
      }
      if (!isServletRequestWrapper(current.getClass())) {
        return false;
      }
      try {
        Method getRequest = current.getClass().getMethod("getRequest");
        current = getRequest.invoke(current);
      } catch (Throwable ignored) {
        return false;
      }
    }
    return false;
  }

  private static boolean isServletRequestWrapper(Class<?> type) {
    for (Class<?> c = type; c != null; c = c.getSuperclass()) {
      String name = c.getName();
      if ("javax.servlet.ServletRequestWrapper".equals(name) || "jakarta.servlet.ServletRequestWrapper".equals(name)) {
        return true;
      }
    }
    return false;
  }
}

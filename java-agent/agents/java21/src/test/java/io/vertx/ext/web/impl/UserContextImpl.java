package io.vertx.ext.web.impl;

import io.vertx.ext.web.RoutingContext;

/** Stands for the class that has him since then. */
public final class UserContextImpl {
  private final RoutingContext ctx;

  public UserContextImpl(RoutingContext ctx) {
    this.ctx = ctx;
  }

  public void setUser(Object user) {}
}

package io.vertx.ext.web.impl;

import io.vertx.ext.web.RoutingContext;

/** Stands for the class that has the user of a request until version 4.5 of Vert.x Web. */
public record RoutingContextImpl(Object request) implements RoutingContext {
  public void setUser(Object user) {}
}

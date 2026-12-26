package org.jboss.resteasy.reactive.server.jaxrs;

/** Stands for the request that a filter of a program on Quarkus gets. */
public record ContainerRequestContextImpl(Object getServerRequestContext) {
  public void setSecurityContext(Object context) {}
}

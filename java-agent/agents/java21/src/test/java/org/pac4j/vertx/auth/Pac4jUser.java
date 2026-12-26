package org.pac4j.vertx.auth;

import java.util.List;

/** Stands for the user that pac4j gives to every request on Vert.x, also when it has no profile for it. */
public record Pac4jUser(List<Object> profiles) {}

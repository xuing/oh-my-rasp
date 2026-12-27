package com.sun.enterprise.admin.util;

/** GlassFish has a class of this name, which sounds like one of Java. The JVM needs the other class to check this one. */
public class GenericAdminAuthenticator {
  Exception refusal(boolean isKnown) {
    return isKnown ? null : new Refusal();
  }

  static class Refusal extends Exception {}
}

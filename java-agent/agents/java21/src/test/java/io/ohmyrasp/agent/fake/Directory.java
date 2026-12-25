package io.ohmyrasp.agent.fake;

import java.util.Map;

/** A context of JNDI that is connected to {@code places}. */
public record Directory(String places) {
  public Map<String, Object> getEnvironment() {
    return Map.of("java.naming.factory.initial", "com.sun.jndi.ldap.LdapCtxFactory", "java.naming.provider.url", places);
  }
}

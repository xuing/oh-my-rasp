package io.ohmyrasp.agent.observe;

import java.util.List;
import java.util.Set;

/**
 * Types that do something as soon as data creates an object of them. Chains that end in a command or a script are made of
 * these, and nobody sends them as plain data.
 */
public final class Gadgets {
  private static final Set<String> TYPES = Set.of(
      "bsh.Interpreter", "bsh.NameSpace", "bsh.This", "bsh.XThis", "bsh.XThis$Handler",
      "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl", "org.apache.xalan.xsltc.trax.TemplatesImpl",
      "com.sun.rowset.JdbcRowSetImpl", "javax.sql.rowset.BaseRowSet", "org.h2.jdbc.JdbcConnection",
      "java.lang.Runtime", "java.lang.ProcessBuilder", "java.lang.ClassLoader", "java.net.URLClassLoader",
      "javax.script.ScriptEngineManager", "javax.naming.InitialContext", "javax.naming.ldap.Rdn$RdnEntry",
      "org.apache.commons.beanutils.BeanComparator",
      "org.codehaus.groovy.runtime.ConvertedClosure", "org.codehaus.groovy.runtime.MethodClosure",
      "org.mozilla.javascript.NativeJavaObject", "org.mozilla.javascript.NativeJavaArray", "org.mozilla.javascript.ScriptableObject",
      "org.mozilla.javascript.tools.shell.Environment",
      "org.springframework.beans.factory.ObjectFactory", "org.springframework.beans.factory.config.MethodInvokingFactoryBean",
      "org.springframework.beans.factory.config.PropertyPathFactoryBean",
      "org.springframework.context.support.ClassPathXmlApplicationContext", "org.springframework.context.support.FileSystemXmlApplicationContext");

  /** Commons Collections calls methods with these. Both its versions no longer let anybody send them. */
  private static final Set<String> FUNCTORS = Set.of("InvokerTransformer", "InstantiateTransformer", "InstantiateFactory", "CloneTransformer",
      "ForClosure", "WhileClosure", "PrototypeFactory$PrototypeCloneFactory", "PrototypeFactory$PrototypeSerializationFactory");
  private static final List<String> COLLECTIONS = List.of("org.apache.commons.collections.functors.", "org.apache.commons.collections4.functors.");

  /** Packages in which no type is plain data. */
  private static final List<String> PACKAGES = List.of("com.rometools.rome.feed.impl.", "com.sun.syndication.feed.impl.",
      "com.sun.org.apache.xpath.internal.", "com.sun.org.apache.xml.internal.", "com.sun.jndi.", "com.sun.xml.internal.ws.", "sun.rmi.");

  private static final String POOLS = "com.mchange.v2.c3p0.";

  private Gadgets() {}

  /** Whether {@code name}, as data writes it, means one of them. */
  static boolean contain(String name) {
    String type = plain(name);
    if (TYPES.contains(type) || type.startsWith(POOLS) || type.startsWith("bsh.BSH")) return true;
    for (String family : COLLECTIONS) if (type.startsWith(family)) return FUNCTORS.contains(type.substring(family.length()));
    for (String family : PACKAGES) if (type.startsWith(family)) return true;
    return false;
  }

  /** The same for a type that is there to be asked for its family. */
  public static boolean contain(Class<?> type) {
    String name = type.getName();
    // The parts of a script that BeanShell has read.
    if (name.startsWith("bsh.") && !TYPES.contains(name)) return Ask.isA(type, "bsh.SimpleNode");
    // What opens a connection, or looks something up. The rest of the pool is plain data.
    if (name.startsWith(POOLS)) return Ask.isA(type, "javax.sql.CommonDataSource", "javax.naming.Referenceable", "javax.naming.spi.ObjectFactory");
    return contain(name);
  }

  /** Libraries take the name of an array as well, and take more brackets off it than there should be. */
  private static String plain(String name) {
    String type = name.trim().replace('/', '.');
    while (type.startsWith("[")) type = type.substring(1);
    if (!type.endsWith(";")) return type;
    while (type.startsWith("L")) type = type.substring(1);
    while (type.endsWith(";")) type = type.substring(0, type.length() - 1);
    return type;
  }
}

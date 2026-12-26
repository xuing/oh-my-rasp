package io.ohmyrasp.agent.asm;

import java.util.List;

/** Where a program gets code or whole objects from: a directory, a class loader, a library, a configuration that names classes. */
final class LoadHookModule extends HookTable {
  private static final String LOOKUP = "beforeLookup(Ljava/lang/Object;)V";
  private static final String LOOKUP_IN = "beforeLookup(Ljava/lang/Object;Ljava/lang/Object;)V";
  private static final String CLASS_LOADER = "beforeClassLoader(Ljava/lang/Object;)V";
  private static final String LIBRARY = "beforeLibrary(Ljava/lang/String;)V";

  LoadHookModule() {
    // Every operation of a directory begins by finding out which directory the name means.
    before("javax/naming/InitialContext.getURLOrDefaultInitCtx(Ljava/lang/String;)Ljavax/naming/Context;", LOOKUP, 0);
    before("javax/naming/InitialContext.getURLOrDefaultInitCtx(Ljavax/naming/Name;)Ljavax/naming/Context;", LOOKUP, 0);
    // Where the name says nothing of a directory, it is one in the directory to which the program connected.
    before("javax/naming/InitialContext.lookup(Ljava/lang/String;)Ljava/lang/Object;", LOOKUP_IN, THIS, 0);
    before("javax/naming/InitialContext.lookup(Ljavax/naming/Name;)Ljava/lang/Object;", LOOKUP_IN, THIS, 0);
    // The JDK has a class for each kind of URL. A server with an InitialContext of its own asks that one itself.
    for (String kind : List.of("dns", "iiop", "ldap", "rmi")) {
      before("com/sun/jndi/url/" + kind + "/" + kind + "URLContext.getRootURLContext(Ljava/lang/String;Ljava/util/Hashtable;)Ljavax/naming/spi/ResolveResult;", LOOKUP, 0);
    }
    before("java/rmi/Naming.lookup(Ljava/lang/String;)Ljava/rmi/Remote;", LOOKUP, 0);
    before("javax/naming/spi/NamingManager.getInitialContext(Ljava/util/Hashtable;)Ljavax/naming/Context;", "beforeDirectory(Ljava/util/Map;)V", 0);

    given(CLASS_LOADER, "java/net/URLClassLoader URL[] <init>");
    given(CLASS_LOADER, "java/net/URLClassLoader URL addURL");
    // OSGi fetches a bundle by itself. Felix and Equinox have the same name for what does it.
    given(CLASS_LOADER, "*/BundleContextImpl FIRST installBundle");
    // Or it is given a stream, and keeps what comes out of that in a file of its own.
    given(CLASS_LOADER, "org/apache/felix/framework/util/WeakZipFileFactory File create");
    given(CLASS_LOADER, "org/eclipse/osgi/storage/bundlefile/ZipBundleFile File <init>");
    before("java/lang/Runtime.load0(Ljava/lang/Class;Ljava/lang/String;)V", LIBRARY, 1);
    before("jdk/internal/loader/RawNativeLibraries.load(Ljava/lang/String;)Ljdk/internal/loader/NativeLibrary;", LIBRARY, 0);
    // Keys may be on a device. The configuration names the library that can ask it, or the directory of NSS.
    before("sun/security/pkcs11/wrapper/PKCS11.<init>(Ljava/lang/String;Ljava/lang/String;)V", LIBRARY, 0);
    before("sun/security/pkcs11/Secmod.initialize(Lsun/security/pkcs11/Secmod$DbMode;Ljava/lang/String;Ljava/lang/String;Z)V", LIBRARY, 2);
    given("beforeConfiguration(Ljava/lang/Object;)V", "*/springframework/beans/factory/xml/XmlBeanDefinitionReader Resource loadBeanDefinitions");
    // Every application of Spring asks for this once, when it has read its configuration.
    given("afterSettings(Ljava/lang/Object;)V", "*/springframework/core/env/AbstractEnvironment THIS validateRequiredProperties");
  }
}

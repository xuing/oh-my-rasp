package io.ohmyrasp.agent.naming;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.hook.HookActivation;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Hashtable;
import java.util.List;
import javax.naming.Context;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

/**
 * Verifies that {@link JndiLookupVisitor} and {@link LookupRoute} observe effective
 * {@link Context#PROVIDER_URL} on relative lookups reaching {@code getDefaultInitCtx()}, while
 * staying completely inert when {@link HookActivation#inactive()} is true.
 */
final class LookupRouteProviderUrlTest {

  @AfterEach
  void restoreActivation() {
    HookActivation.activate();
  }

  @Test
  void providerUrlObservesRelativeLookupEnvironmentAndSkipsWhenAlreadySelectedOrInactive() {
    HookActivation.activate();
    Object ctx = new Object();
    String relativeName = "Exploit";
    Hashtable<String, Object> env = new Hashtable<String, Object>();
    env.put(Context.PROVIDER_URL, "ldap://attacker.example:1389/dc=evil");

    Object token = LookupRoute.enter(ctx, relativeName, "InitialContext.lookup");
    try {
      String url = LookupRoute.providerUrl(env, ctx, relativeName);
      assertEquals("ldap://attacker.example:1389/dc=evil", url);
      assertEquals("InitialContext.lookup", LookupRoute.providerOperation(url, ctx, relativeName));
      // Second consultation inside the same frame does not double-report.
      assertNull(LookupRoute.providerUrl(env, ctx, relativeName));
    } finally {
      LookupRoute.exit(token);
    }

    // Space-separated failover list selects the remote URL token.
    Hashtable<String, Object> multi = new Hashtable<String, Object>();
    multi.put(Context.PROVIDER_URL, "  dns:attacker.example/zone  ldap://backup:389/dc=x  ");
    token = LookupRoute.enter(ctx, relativeName, "InitialContext.lookup");
    try {
      assertEquals("dns:attacker.example/zone", LookupRoute.providerUrl(multi, ctx, relativeName));
    } finally {
      LookupRoute.exit(token);
    }

    // When a URL scheme was already selected via getURLScheme, providerUrl does not re-emit.
    String fullUrl = "rmi://attacker.example:1099/Obj";
    token = LookupRoute.enter(ctx, fullUrl, "InitialContext.lookup");
    try {
      assertEquals("InitialContext.lookup", LookupRoute.selecting(fullUrl, "rmi", ctx, fullUrl));
      assertNull(LookupRoute.providerUrl(env, ctx, fullUrl));
    } finally {
      LookupRoute.exit(token);
    }

    // Inactive hooks stay completely inert.
    HookActivation.deactivate();
    assertNull(LookupRoute.providerUrl(env, ctx, relativeName));
    assertNull(LookupRoute.providerOperation("ldap://attacker.example:1389/dc=evil", ctx, relativeName));
  }

  @Test
  void jndiLookupVisitorHooksGetDefaultInitCtxForProviderUrl() throws Exception {
    byte[] original;
    try (InputStream in = ClassLoader.getSystemResourceAsStream("javax/naming/InitialContext.class")) {
      ByteArrayOutputStream buf = new ByteArrayOutputStream();
      byte[] chunk = new byte[4096];
      int n;
      while ((n = in.read(chunk)) >= 0) {
        buf.write(chunk, 0, n);
      }
      original = buf.toByteArray();
    }
    ClassReader reader = new ClassReader(original);
    ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
    final Type fakeHooks = Type.getObjectType("io/ohmyrasp/agent/hook/OhMyRaspHooks");
    reader.accept(
        new ClassVisitor(Opcodes.ASM9, writer) {
          @Override
          public MethodVisitor visitMethod(
              int access, String name, String desc, String sig, String[] exceptions) {
            return JndiLookupVisitor.wrap(
                JndiLookupVisitor.INITIAL,
                super.visitMethod(access, name, desc, sig, exceptions),
                access,
                name,
                desc,
                fakeHooks);
          }
        },
        ClassReader.EXPAND_FRAMES);

    final List<String> injectedIn = new ArrayList<String>();
    new ClassReader(writer.toByteArray())
        .accept(
            new ClassVisitor(Opcodes.ASM9) {
              @Override
              public MethodVisitor visitMethod(
                  int access, final String methodName, final String desc, String sig, String[] ex) {
                return new MethodVisitor(Opcodes.ASM9) {
                  @Override
                  public void visitMethodInsn(
                      int op, String owner, String name, String descriptor, boolean itf) {
                    if (op == Opcodes.INVOKESTATIC
                        && "io/ohmyrasp/agent/naming/LookupRoute".equals(owner)
                        && "providerUrl".equals(name)) {
                      injectedIn.add(methodName + desc);
                    }
                  }
                };
              }
            },
            0);
    assertTrue(
        injectedIn.contains("getURLOrDefaultInitCtx(Ljava/lang/String;)Ljavax/naming/Context;"),
        "expected providerUrl hook in String overload: " + injectedIn);
    assertTrue(
        injectedIn.contains("getURLOrDefaultInitCtx(Ljavax/naming/Name;)Ljavax/naming/Context;"),
        "expected providerUrl hook in Name overload: " + injectedIn);
  }

  @Test
  void loopbackRegistryContextInitMatchesOnlyBareStartupInit() {
    assertTrue(LookupRoute.isBareLoopbackRmiUrl("rmi://127.0.0.1:1099"));
    assertTrue(LookupRoute.isBareLoopbackRmiUrl("rmi://localhost:1099/"));
    assertTrue(LookupRoute.isBareLoopbackRmiUrl("rmi://[::1]:1099"));
    assertFalse(LookupRoute.isBareLoopbackRmiUrl("rmi://127.0.0.1:1099/Object"));
    assertFalse(LookupRoute.isBareLoopbackRmiUrl("rmi://remote.example:1099"));
    assertFalse(LookupRoute.isBareLoopbackRmiUrl("ldap://127.0.0.1:1389"));
    assertFalse(LookupRoute.isBareLoopbackRmiUrl("rmi://user@127.0.0.1:1099"));

    StackTraceElement[] initStack =
        new StackTraceElement[] {
          new StackTraceElement(
              "com.sun.jndi.toolkit.url.GenericURLContext", "lookup", "GenericURLContext.java", 215),
          new StackTraceElement(
              "com.sun.jndi.rmi.registry.RegistryContextFactory",
              "getInitialContext",
              "RegistryContextFactory.java",
              69),
          new StackTraceElement("javax.naming.InitialContext", "<init>", "InitialContext.java", 192),
        };
    assertTrue(LookupRoute.isInitialContextRegistryFactoryStack(initStack));

    StackTraceElement[] lookupStack =
        new StackTraceElement[] {
          new StackTraceElement(
              "com.sun.jndi.rmi.registry.RegistryContextFactory",
              "getInitialContext",
              "RegistryContextFactory.java",
              69),
          new StackTraceElement("javax.naming.InitialContext", "lookup", "InitialContext.java", 417),
        };
    assertFalse(LookupRoute.isInitialContextRegistryFactoryStack(lookupStack));

    // Inside HTTP requests or active lookup frames, never exempt.
    assertFalse(LookupRoute.isLoopbackRegistryContextInit("rmi://127.0.0.1:1099", "URLContext.lookup", true));
    assertFalse(LookupRoute.isLoopbackRegistryContextInit("rmi://127.0.0.1:1099", "InitialContext.lookup", false));

    // Startup java:comp/... fallback to bare loopback rmi:// provider is allowed only outside requests.
    Object ctx = new Object();
    Object token = LookupRoute.enter(ctx, "java:comp/env/solr/home", "InitialContext.lookup");
    try {
      assertTrue(LookupRoute.isStartupLocalJavaNamespaceFallback("rmi://127.0.0.1:1099", "InitialContext.lookup", false));
      assertFalse(LookupRoute.isStartupLocalJavaNamespaceFallback("rmi://127.0.0.1:1099", "InitialContext.lookup", true));
      assertFalse(LookupRoute.isStartupLocalJavaNamespaceFallback("ldap://attacker.example:1389", "InitialContext.lookup", false));
      assertFalse(LookupRoute.isStartupLocalJavaNamespaceFallback("rmi://127.0.0.1:1099/Exploit", "InitialContext.lookup", false));
    } finally {
      LookupRoute.exit(token);
    }
    token = LookupRoute.enter(ctx, "Exploit", "InitialContext.lookup");
    try {
      assertFalse(LookupRoute.isStartupLocalJavaNamespaceFallback("rmi://127.0.0.1:1099", "InitialContext.lookup", false));
    } finally {
      LookupRoute.exit(token);
    }
  }
}

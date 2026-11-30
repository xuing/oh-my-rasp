package io.ohmyrasp.agent.backport;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.hook.HookActivation;
import io.ohmyrasp.agent.java8.Java8DeserializationTransformer;
import io.ohmyrasp.agent.java8.Java8RaspBlockException;
import io.ohmyrasp.agent.java8.Java8RaspHooks;
import io.ohmyrasp.agent.sql.SqlStatement;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * Verifies HANDOFF 5.4 SQL, JNDI, and deserialization parity fixes on the backport lines.
 */
final class Java8ParityFixesTest {
  @TempDir Path tempDir;

  @BeforeEach
  void setUp() throws Exception {
    HookActivation.activate();
    Path control = tempDir.resolve("control.json");
    Files.write(
        control,
        "{\"mode\":\"block\",\"outside_request\":\"block\"}".getBytes(StandardCharsets.UTF_8));
    ControlAccess.poll(control);
    System.setProperty("ohmyrasp.java8.log", tempDir.resolve("events.jsonl").toString());
  }

  @AfterEach
  void tearDown() {
    Java8RaspHooks.afterHttpRequest();
    System.clearProperty("ohmyrasp.java8.log");
    System.clearProperty("ohmyrasp.java8.block");
    ControlAccess.poll(tempDir.resolve("absent-control.json"));
  }

  @Test
  void sqlRecognizesParenthesizedTautologyWithoutQuotedColumnOrPostgresBenchmarkFalsePositives() {
    assertThrows(
        Java8RaspBlockException.class,
        () -> Java8RaspHooks.beforeSqlStatement("SELECT * FROM users WHERE id = 1 OR (2 > 1)"));
    assertDoesNotThrow(
        () ->
            Java8RaspHooks.beforeSqlStatement(
                "SELECT * FROM users WHERE status = 'ok' OR \"label\" = \"label\""));
    assertDoesNotThrow(
        () -> Java8RaspHooks.beforeSqlStatement("SELECT * FROM users WHERE id = 1 OR (1 > 2)"));
    assertDoesNotThrow(
        () -> Java8RaspHooks.beforeSqlStatement("SELECT reporting.benchmark(42) FROM metrics"));
    assertTrue(
        !new SqlStatement("SELECT benchmark(42)", "org.postgresql.jdbc.PgStatement")
            .matchesSinkPolicy());
  }

  @Test
  void jndiBlocksDnsIiopnameAndNisSchemesWhileAllowingLocalJavaNamespace() {
    String[] remoteTargets =
        new String[] {
          "dns://8.8.8.8/attacker.example",
          "dns:attacker.example/Exploit",
          "iiopname://attacker.example:1050/Exploit",
          "iiopname:1.2@attacker.example:1050/Exploit",
          "nis://attacker.example/domain/map",
        };
    for (String target : remoteTargets) {
      assertThrows(
          Java8RaspBlockException.class,
          () -> Java8RaspHooks.onJndiRoute(target, "InitialContext.lookup"),
          "expected block for " + target);
    }
    assertDoesNotThrow(
        () ->
            Java8RaspHooks.onJndiRoute(
                "java:comp/env/jdbc/AppDataSource", "InitialContext.lookup"));
  }

  @Test
  void deserializationReplacementHookBlocksListedObjectsAndAllowsBenignReplacements()
      throws Exception {
    assertDoesNotThrow(() -> Java8RaspHooks.afterObjectStreamObjectReplace(null));
    assertDoesNotThrow(() -> Java8RaspHooks.afterObjectStreamObjectReplace("benign-replacement"));

    // ProcessBuilder is on StreamTypeNames; returning it from readResolve/resolveObject must block.
    assertThrows(
        Java8RaspBlockException.class,
        () -> Java8RaspHooks.afterObjectStreamObjectReplace(new ProcessBuilder("echo", "ok")));

    // A proxy replacement implementing only benign interfaces stays allowed.
    Object benignProxy =
        Proxy.newProxyInstance(
            getClass().getClassLoader(),
            new Class<?>[] {Runnable.class},
            new InvocationHandler() {
              @Override
              public Object invoke(Object proxy, Method method, Object[] args) {
                return null;
              }
            });
    assertDoesNotThrow(() -> Java8RaspHooks.afterObjectStreamObjectReplace(benignProxy));

    String log =
        new String(Files.readAllBytes(tempDir.resolve("events.jsonl")), StandardCharsets.UTF_8);
    assertTrue(log.contains("replaced_object"), log);
    assertTrue(log.contains("java.lang.ProcessBuilder"), log);
  }

  @Test
  void objectStreamResolutionTransformerHooksReadResolveAndResolveObject() throws Exception {
    byte[] original;
    try (InputStream in =
        ClassLoader.getSystemResourceAsStream("java/io/ObjectInputStream.class")) {
      ByteArrayOutputStream buffer = new ByteArrayOutputStream();
      byte[] chunk = new byte[4096];
      int read;
      while ((read = in.read(chunk)) >= 0) {
        buffer.write(chunk, 0, read);
      }
      original = buffer.toByteArray();
    }
    byte[] woven =
        new Java8DeserializationTransformer()
            .transform(null, "java/io/ObjectInputStream", null, null, original);
    final List<String> injectedIn = new ArrayList<String>();
    new ClassReader(woven)
        .accept(
            new ClassVisitor(Opcodes.ASM9) {
              @Override
              public MethodVisitor visitMethod(
                  int access, final String methodName, String desc, String sig, String[] ex) {
                return new MethodVisitor(Opcodes.ASM9) {
                  @Override
                  public void visitMethodInsn(
                      int op, String owner, String name, String descriptor, boolean itf) {
                    if (op == Opcodes.INVOKESTATIC
                        && "afterObjectStreamObjectReplace".equals(name)
                        && "(Ljava/lang/Object;)V".equals(descriptor)) {
                      injectedIn.add(methodName);
                    }
                  }
                };
              }
            },
            0);
    assertTrue(
        injectedIn.contains("readOrdinaryObject"), "expected readResolve hook: " + injectedIn);
    assertTrue(injectedIn.contains("checkResolve"), "expected resolveObject hook: " + injectedIn);
  }
}

package io.ohmyrasp.agent.launch;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.OhMyRaspAgent;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.io.UnsupportedEncodingException;
import java.lang.instrument.Instrumentation;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.URL;
import java.net.URLClassLoader;
import java.util.concurrent.CountDownLatch;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AgentLauncherTest {

  private final ByteArrayOutputStream captured = new ByteArrayOutputStream();
  private PrintStream err;

  @TempDir File temp;

  @BeforeEach
  void prepare() throws UnsupportedEncodingException {
    clearState();
    Starting.calls = 0;
    Slow.calls = 0;
    err = new PrintStream(captured, true, "UTF-8");
  }

  @AfterEach
  void clearState() {
    setState(null);
    System.clearProperty(AgentLauncher.STATE_PROPERTY);
  }

  /** The launcher's own state; tests reset it, nothing in the agent writes it from outside. */
  private static void setState(String value) {
    try {
      Field field = AgentLauncher.class.getDeclaredField("state");
      field.setAccessible(true);
      field.set(null, value);
    } catch (ReflectiveOperationException e) {
      throw new AssertionError(e);
    }
  }

  @Test
  void startsTheAgentAndRecordsIt() {
    assertTrue(launch(Starting.class.getName()));
    assertEquals(1, Starting.calls);
    assertEquals("installed", System.getProperty(AgentLauncher.STATE_PROPERTY));
    assertEquals("", output());
  }

  @Test
  void aSecondLaunchSaysAnAgentIsActiveAndStartsNothing() throws IOException {
    launch(Starting.class.getName());
    assertFalse(launch(Starting.class.getName()));
    assertEquals(1, Starting.calls);
    assertEquals("{\"event\":\"ohmyrasp-agent-skipped\",\"reason\":\"already-active\",\"java_version\":\""
        + javaVersion() + "\",\"state\":\"installed\"}", output());
  }

  @Test
  void aLaunchDuringAnotherStartStartsNothing() throws IOException {
    setState("starting");
    assertFalse(launch(Starting.class.getName()));
    assertEquals(0, Starting.calls);
    assertTrue(output().contains("\"reason\":\"already-active\",\"java_version\""), output());
  }

  @Test
  void anotherDefinitionsStateStopsThisLaunch() throws Exception {
    // A second definition of AgentLauncher, as the bootstrap loader makes once the agent appended its JAR.
    // The state an earlier release recorded ("installed:<line>") counts too.
    URL classes = AgentLauncher.class.getProtectionDomain().getCodeSource().getLocation();
    URLClassLoader loader = new URLClassLoader(new URL[] {classes}, null);
    try {
      Class<?> other = loader.loadClass(AgentLauncher.class.getName());
      Field field = other.getDeclaredField("state");
      field.setAccessible(true);
      field.set(null, "installed:java8");
      assertFalse(AgentLauncher.launch("agentmain", "", loadedClasses(AgentLauncher.class, other),
          getClass().getClassLoader(), Starting.class.getName(), err));
      assertEquals(0, Starting.calls);
      assertTrue(output().endsWith("\"state\":\"installed:java8\"}"), output());
      // And the other way round: this definition's state is what the other one reads.
      field.set(null, null);
      captured.reset();
      assertTrue(launch(Starting.class.getName()));
      Method recorded = other.getDeclaredMethod("recorded", Instrumentation.class);
      recorded.setAccessible(true);
      assertEquals("installed", recorded.invoke(null, loadedClasses(other, AgentLauncher.class)));
      // A shield has its release in a package of its own.
      Class<?> ofAShield = new ClassLoader(null) {
        Class<?> define(byte[] file) {
          return defineClass(null, file, 0, file.length);
        }
      }.define(new String(classFile(), "ISO-8859-1").replace("ohmyrasp/agent/launch", "r1a2b3c4/agent/launch").getBytes("ISO-8859-1"));
      assertEquals("io.r1a2b3c4.agent.launch.AgentLauncher", ofAShield.getName());
      assertEquals("installed", recorded.invoke(null, loadedClasses(ofAShield, AgentLauncher.class)));
      setState(null);
      field = ofAShield.getDeclaredField("state");
      field.setAccessible(true);
      field.set(null, "installed");
      assertFalse(AgentLauncher.launch("premain", "", loadedClasses(ofAShield), getClass().getClassLoader(), Starting.class.getName(), err));
    } finally {
      loader.close();
    }
  }

  /** Its state is none of ours. And whoever asks for it has it set itself up, which may wait for the program to start. */
  @Test
  void aClassOfTheProgramWithANameLikeOursIsLeftAlone() throws Exception {
    Class<?> other = Class.forName("com.vendor.agent.launch.AgentLauncher", false, getClass().getClassLoader());
    assertTrue(AgentLauncher.launch("premain", "", loadedClasses(other), getClass().getClassLoader(), Starting.class.getName(), err), output());
    assertNull(System.getProperty("com.vendor.agent.launch"));
  }

  @Test
  void racingLaunchesStartOneAgent() throws Exception {
    final CountDownLatch ready = new CountDownLatch(2);
    final Object[] results = new Object[2];
    Thread[] threads = new Thread[2];
    for (int i = 0; i < 2; i++) {
      final int index = i;
      threads[i] = new Thread(new Runnable() {
        @Override
        public void run() {
          ready.countDown();
          try {
            ready.await();
            results[index] = launch(Slow.class.getName());
          } catch (Exception e) {
            results[index] = e.toString();
          }
        }
      });
      threads[i].start();
    }
    for (Thread thread : threads) {
      thread.join(10000);
    }
    assertEquals(1, Slow.calls);
    assertTrue(Boolean.TRUE.equals(results[0]) != Boolean.TRUE.equals(results[1]), results[0] + " " + results[1]);
    assertTrue(output().contains("\"reason\":\"already-active\""), output());
  }

  private static byte[] classFile() throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    InputStream in = AgentLauncher.class.getResourceAsStream("AgentLauncher.class");
    for (int next = in.read(); next >= 0; next = in.read()) out.write(next);
    in.close();
    return out.toByteArray();
  }

  /** An Instrumentation whose getAllLoadedClasses returns {@code classes}; nothing else is called. */
  private static Instrumentation loadedClasses(final Class<?>... classes) {
    return (Instrumentation) Proxy.newProxyInstance(Instrumentation.class.getClassLoader(),
        new Class<?>[] {Instrumentation.class}, new InvocationHandler() {
          @Override
          public Object invoke(Object proxy, Method method, Object[] args) {
            if (method.getName().equals("getAllLoadedClasses")) {
              return classes;
            }
            throw new UnsupportedOperationException(method.getName());
          }
        });
  }

  @Test
  void statePropertiesSetFromOutsideDoNotStopTheStart() throws IOException {
    // As if the command line carried -Dohmyrasp.agent.state=installed.
    System.setProperty(AgentLauncher.STATE_PROPERTY, "installed");
    assertTrue(launch(Starting.class.getName()));
    assertEquals(1, Starting.calls);
    assertEquals("", output());
    assertEquals("installed", System.getProperty(AgentLauncher.STATE_PROPERTY));
  }

  @Test
  void anAgentThatThrowsIsReportedAndLaterHealthyLaunchCanProceed() throws IOException {
    assertFalse(launch(Throwing.class.getName()));
    String failed = output();
    assertTrue(failed.startsWith("{\"event\":\"ohmyrasp-agent-start-failed\","
        + "\"protection\":\"inactive or incomplete\","), failed);
    assertTrue(failed.endsWith(",\"exception\":\"java.lang.NoClassDefFoundError\","
        + "\"message\":\"java/sql/DriverManager \\\"quoted\\\"\\n\\u0001\"}"), failed);
    assertEquals("failed", System.getProperty(AgentLauncher.STATE_PROPERTY));

    captured.reset();
    // The earlier attempt failed before committing, so a subsequent healthy load is not poisoned.
    assertTrue(launch(Starting.class.getName()));
    assertEquals(1, Starting.calls);
    assertEquals("", output());
    assertEquals("installed", System.getProperty(AgentLauncher.STATE_PROPERTY));

    // Once a healthy start commits, any further load is skipped as already-active.
    assertFalse(launch(Starting.class.getName()));
    assertEquals(1, Starting.calls);
    assertEquals("{\"event\":\"ohmyrasp-agent-skipped\",\"reason\":\"already-active\",\"java_version\":\""
        + javaVersion() + "\",\"state\":\"installed\"}", output());
  }

  @Test
  void anEntryWithoutTheMethodIsReportedAsAStartFailureAndDoesNotPoisonLaterLaunch() throws IOException {
    assertFalse(launch(NoEntryMethod.class.getName()));
    assertTrue(output().contains("\"exception\":\"java.lang.NoSuchMethodException\""), output());
    assertEquals("failed", System.getProperty(AgentLauncher.STATE_PROPERTY));

    captured.reset();
    assertTrue(launch(Starting.class.getName()));
    assertEquals(1, Starting.calls);
    assertEquals("installed", System.getProperty(AgentLauncher.STATE_PROPERTY));
  }

  @Test
  void concurrentRetryAfterFailureNeverHasInstalledStateOverwrittenByFailedPublish() throws Exception {
    for (int iter = 0; iter < 50; iter++) {
      clearState();
      Starting.calls = 0;
      final java.util.concurrent.CountDownLatch failedStarted = new java.util.concurrent.CountDownLatch(1);
      final java.util.concurrent.CountDownLatch go = new java.util.concurrent.CountDownLatch(1);
      Thread failing = new Thread(new Runnable() {
        @Override public void run() {
          try {
            failedStarted.countDown();
            go.await();
            AgentLauncher.launch("premain", "", null, AgentLauncherTest.class.getClassLoader(),
                Throwing.class.getName(), new PrintStream(new ByteArrayOutputStream(), true, "UTF-8"));
          } catch (Exception ignored) {
          }
        }
      });
      final boolean[] retryResult = new boolean[1];
      Thread retrying = new Thread(new Runnable() {
        @Override public void run() {
          try {
            failedStarted.await();
            go.countDown();
            for (int attempt = 0; attempt < 200 && !retryResult[0]; attempt++) {
              retryResult[0] = AgentLauncher.launch("premain", "", null, AgentLauncherTest.class.getClassLoader(),
                  Starting.class.getName(), new PrintStream(new ByteArrayOutputStream(), true, "UTF-8"));
              if (!retryResult[0]) {
                Thread.yield();
              }
            }
          } catch (Exception ignored) {
          }
        }
      });
      failing.start();
      retrying.start();
      failing.join(5000);
      retrying.join(5000);
      assertTrue(retryResult[0], "retry should succeed once failed attempt releases claim");
      assertEquals("installed", System.getProperty(AgentLauncher.STATE_PROPERTY),
          "failed attempt must publish failed under lock before releasing claim");
    }
  }

  @Test
  void aShieldIsTakenOutAndComesBack() throws Exception {
    int starts = OhMyRaspAgent.starts;
    int ends = OhMyRaspAgent.ends;
    for (int turn = 1; turn <= 2; turn++) {
      AutoCloseable running = AgentLauncher.startShield(null, temp);
      assertEquals("installed", System.getProperty(AgentLauncher.STATE_PROPERTY));
      assertEquals(starts + turn, OhMyRaspAgent.starts);
      running.close();
      assertEquals("removed", System.getProperty(AgentLauncher.STATE_PROPERTY));
      assertEquals(ends + turn, OhMyRaspAgent.ends);
    }
    assertTrue(launch(Starting.class.getName()), "the JVM takes no other agent after the shield is out");
  }

  @Test
  void aShieldDoesNotStartBesideAnAgentOfTheCommandLine() {
    launch(Starting.class.getName());
    int starts = OhMyRaspAgent.starts;
    Exception refused = assertThrows(IllegalStateException.class, () -> AgentLauncher.startShield(null, temp));
    assertTrue(refused.getMessage().contains("-javaagent"), refused.getMessage());
    assertEquals(starts, OhMyRaspAgent.starts);
    assertEquals("installed", System.getProperty(AgentLauncher.STATE_PROPERTY));
  }

  /** Whoever installs the shield gets the reason itself, and the next one can start. */
  @Test
  void aShieldThatFailsSaysWhyAndLeavesTheWayFree() throws Exception {
    Exception failure = assertThrows(IllegalStateException.class, () -> AgentLauncher.startShield(null, null));
    assertEquals("no JAR", failure.getMessage());
    assertEquals("failed", System.getProperty(AgentLauncher.STATE_PROPERTY));
    AgentLauncher.startShield(null, temp).close();
  }

  @Test
  void escapesJson() {
    assertEquals("a\\\\b\\\"c\\td\\u001f", AgentLauncher.json("a\\b\"c\td\u001f"));
  }

  /** Launches {@code agentClass} in place of the agent, through this test's class loader. */
  private boolean launch(String agentClass) {
    return AgentLauncher.launch("premain", "", null, getClass().getClassLoader(), agentClass, err);
  }

  private String output() {
    try {
      return captured.toString("UTF-8").trim();
    } catch (UnsupportedEncodingException e) {
      throw new AssertionError(e);
    }
  }

  private static String javaVersion() {
    return AgentLauncher.json(System.getProperty("java.version"));
  }

  public static final class Starting {
    static int calls;

    public static void premain(String agentArgs, Instrumentation instrumentation) {
      calls++;
    }
  }

  public static final class Slow {
    static volatile int calls;

    public static void premain(String agentArgs, Instrumentation instrumentation) throws InterruptedException {
      calls++;
      Thread.sleep(300);
    }
  }

  public static final class Throwing {
    public static void premain(String agentArgs, Instrumentation instrumentation) {
      throw new NoClassDefFoundError("java/sql/DriverManager \"quoted\"\n\u0001");
    }
  }

  public static final class NoEntryMethod {}
}

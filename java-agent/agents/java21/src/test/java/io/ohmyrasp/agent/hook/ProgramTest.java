package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

import example.Program;
import io.ohmyrasp.agent.core.Action;
import io.ohmyrasp.agent.core.Observation;
import io.ohmyrasp.agent.core.Verdict;
import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.fake.FakeResponse;
import io.ohmyrasp.agent.log.JsonEventLogger;
import io.ohmyrasp.agent.observe.Checkpoint;
import io.ohmyrasp.agent.observe.Forgotten;
import io.ohmyrasp.agent.runtime.Installation;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.function.Executable;

/**
 * For tests of what the agent does for a program that it watches. A test calls the hooks as the injected code does and
 * looks at what comes out: an exception, an event, or a call that goes on as if nothing had been there. The agent is in the
 * mode {@code block} until a test says something else.
 *
 * <p>The agent leaves its own packages out of the calls it looks at, and these tests with them, so what is written in a test
 * does not count as written in the program. Code that has to count is in the package {@code example}. A call that comes
 * from no such code looks like one that data decided, so a hook is called inside {@link #serve}, {@link #allowed} or
 * {@link #refused}.
 */
public abstract class ProgramTest {
  static {
    System.setProperty("demo.commands", "printf, uptime");
  }

  private static final Pattern EVENT = Pattern.compile("\"algorithm\":\"([^\"]*)\",\"action\":\"([^\"]*)\"");

  /** What was judged and what became of it, in order. */
  protected final List<Observation> operations = new ArrayList<>();
  protected final List<Verdict> verdicts = new ArrayList<>();
  protected final FakeResponse response = new FakeResponse("text/html;charset=UTF-8");
  private final ByteArrayOutputStream events = new ByteArrayOutputStream();

  @BeforeEach
  final void install() {
    var out = new PrintStream(events, true, StandardCharsets.UTF_8);
    OhMyRaspHooks.reportTo(JsonEventLogger.newForTesting(null, "stdout", 0, true, out, out));
    Checkpoint.witness = (seen, verdict) -> {
      operations.add(seen);
      verdicts.add(verdict);
    };
    Installation.is("{\"mode\":\"block\"}");
  }

  @AfterEach
  final void uninstall() {
    OhMyRaspHooks.reportTo(null);
    Checkpoint.witness = null;
    Forgotten.applications();
    Installation.isNew();
  }

  /** The program does {@code work} for {@code request}. */
  protected final void serve(Object request, Executable work) {
    Object entered = OhMyRaspHooks.enterRequest(request, response);
    if (OhMyRaspHooks.isRefused(entered)) return;
    OhMyRaspHooks.beforeServlet();
    try {
      Program.does(work::execute);
    } catch (Throwable failure) {
      throw ProgramTest.<RuntimeException>unchecked(failure);
    } finally {
      OhMyRaspHooks.exitRequest(entered);
    }
  }

  @SuppressWarnings("unchecked")
  private static <T extends Throwable> T unchecked(Throwable failure) throws T {
    throw (T) failure;
  }

  protected static void start(String... command) {
    OhMyRaspHooks.beforeStart(command);
  }

  /** The program starts {@code command} for the request, and must not. */
  protected static OhMyRaspBlockException refused(Executable work) {
    return assertThrows(OhMyRaspBlockException.class, work);
  }

  protected static void allowed(Executable work) {
    assertDoesNotThrow(work);
  }

  /** The events so far, each as its rule and what was done, such as {@code read_private block}. */
  protected final List<String> events() {
    var found = new ArrayList<String>();
    for (Matcher event = EVENT.matcher(log()); event.find(); ) found.add(event.group(1) + ' ' + event.group(2));
    return found;
  }

  /** The events so far as they are written. */
  protected final String log() {
    return events.toString(StandardCharsets.UTF_8);
  }

  protected final Verdict last() {
    return verdicts.isEmpty() ? null : verdicts.get(verdicts.size() - 1);
  }

  /** Where the text came from that decided the last operation, such as {@code parameter id}, or null when nobody's did. */
  protected final String place() {
    return last() == null || last().action() == Action.ALLOW ? null : last().place();
  }
}

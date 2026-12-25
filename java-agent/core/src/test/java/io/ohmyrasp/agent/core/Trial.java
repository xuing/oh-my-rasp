package io.ohmyrasp.agent.core;

import static org.junit.platform.engine.discovery.DiscoverySelectors.selectClass;
import static org.junit.platform.engine.discovery.DiscoverySelectors.selectUniqueId;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.platform.engine.DiscoverySelector;
import org.junit.platform.engine.TestExecutionResult;
import org.junit.platform.launcher.Launcher;
import org.junit.platform.launcher.TestExecutionListener;
import org.junit.platform.launcher.TestIdentifier;
import org.junit.platform.launcher.core.LauncherDiscoveryRequestBuilder;
import org.junit.platform.launcher.core.LauncherFactory;

/**
 * One copy of the judgement with the switches in it ({@link Breakages}), at work. {@link Mutation} and {@link Corpus} load
 * this class once for every copy, beside the changed classes, and call it by name: what goes in and out is of the JDK only,
 * because every copy has classes of its own. It runs the unit tests and judges recorded lines, unbroken and broken.
 */
public final class Trial {
  private static List<Observation.Known> seen = List.of();
  private static String[] verdicts;
  /** For every place, the lines whose judgement goes through it. */
  private static int[][] linesAt;
  private static long[] askedByLine;
  private static Launcher launcher;
  /** For every unit test: the places it goes through, and how many it asked. */
  private static final Map<String, BitSet> tests = new LinkedHashMap<>();
  private static final Map<String, Long> askedByTest = new LinkedHashMap<>();

  private Trial() {}

  /**
   * Judges every line and runs every test once, unbroken, and notes which places each goes through.
   *
   * @param lines recorded lines as {@link Recording#parse} gives them
   * @param testClasses the unit tests, by name
   * @return the verdict of every line, then the names of the tests that fail as they are
   */
  public static List<String> start(List<Map<String, Object>> lines, List<String> testClasses, int places) throws ClassNotFoundException {
    seen = lines.stream().map(Recording::observation).toList();
    verdicts = new String[seen.size()];
    askedByLine = new long[seen.size()];
    var reached = new ArrayList<List<Integer>>();
    for (int place = 0; place < places; place++) reached.add(new ArrayList<>());
    for (int line = 0; line < seen.size(); line++) {
      Broken.reached = new BitSet(places);
      Broken.asked = 0;
      verdicts[line] = judge(seen.get(line));
      askedByLine[line] = Broken.asked;
      for (int place = Broken.reached.nextSetBit(0); place >= 0; place = Broken.reached.nextSetBit(place + 1)) reached.get(place).add(line);
    }
    linesAt = new int[places][];
    for (int place = 0; place < places; place++) linesAt[place] = reached.get(place).stream().mapToInt(Integer::intValue).toArray();
    var result = new ArrayList<>(List.of(verdicts));
    result.addAll(run(classes(testClasses), true));
    Broken.reached = null;
    return result;
  }

  /**
   * Breaks one place and asks the tests and the lines that go through it.
   *
   * @return the first unit test that fails, or null; then the first line that is judged differently, or -1
   */
  public static Object[] notices(int place) {
    var asking = new ArrayList<DiscoverySelector>();
    tests.forEach((test, reached) -> { if (reached.get(place)) asking.add(selectUniqueId(test)); });
    Broken.on = place;
    try {
      List<String> failed = asking.isEmpty() ? List.of() : run(asking, false);
      int noticed = -1;
      for (int i = 0; i < linesAt[place].length && noticed < 0; i++) {
        int line = linesAt[place][i];
        Broken.asked = 0;
        Broken.limit = 20 * askedByLine[line] + 100_000;
        if (!judge(seen.get(line)).equals(verdicts[line])) noticed = line;
      }
      return new Object[] {failed.isEmpty() ? null : failed.get(0), noticed};
    } finally {
      Broken.on = -1;
      Broken.limit = Long.MAX_VALUE;
    }
  }

  /** The lines whose judgement goes through a place, as {@link #start} found them. */
  public static int[] linesAt(int place) {
    return linesAt[place];
  }

  /**
   * The same for a place that is read when the classes are loaded. This copy has to be a new one, and nothing in it may
   * have run: the place is broken first, and then everything is asked.
   *
   * @param lines the lines that another copy found to go through the place
   * @param unbroken the verdict of each of them as {@link #start} gave it there
   */
  public static Object[] noticesFromStart(int place, List<Map<String, Object>> lines, List<String> unbroken, List<String> testClasses) throws ClassNotFoundException {
    Broken.on = place;
    Broken.limit = 50_000_000;
    List<String> failed = run(classes(testClasses), false);
    int noticed = -1;
    for (int line = 0; line < lines.size() && noticed < 0; line++) {
      Broken.asked = 0;
      if (!judge(Recording.observation(lines.get(line))).equals(unbroken.get(line))) noticed = line;
    }
    return new Object[] {failed.isEmpty() ? null : failed.get(0), noticed};
  }

  /**
   * Judges one line, unbroken and then with every place of {@code wanted} broken that the judgement goes through.
   *
   * @param atStart the places that only a copy of its own can break
   * @return the verdict, then the places that change it, then the places of {@code atStart} that such a copy has to be asked about,
   *     then all that it asked about
   */
  public static Object[] look(Map<String, Object> line, BitSet wanted, BitSet atStart) {
    Observation.Known observation = Recording.observation(line);
    Broken.reached = new BitSet();
    Broken.asked = 0;
    String verdict = judge(observation);
    BitSet asking = Broken.reached;
    long asked = Broken.asked;
    Broken.reached = null;
    asking.and(wanted);
    var all = (BitSet) asking.clone();
    var others = (BitSet) asking.clone();
    others.and(atStart);
    asking.andNot(atStart);
    var noticed = new BitSet();
    Broken.limit = 20 * asked + 100_000;
    for (int place = asking.nextSetBit(0); place >= 0; place = asking.nextSetBit(place + 1)) {
      Broken.on = place;
      Broken.asked = 0;
      if (!judge(observation).equals(verdict)) noticed.set(place);
    }
    Broken.on = -1;
    Broken.limit = Long.MAX_VALUE;
    return new Object[] {verdict, noticed, others, all};
  }

  /** Breaks a place for good. For a copy that judges lines with {@link #verdict} and nothing else. */
  public static void breakAt(int place) {
    Broken.on = place;
    Broken.limit = 50_000_000;
  }

  public static String verdict(Map<String, Object> line) {
    Broken.asked = 0;
    return judge(Recording.observation(line));
  }

  /** The verdict as a recording writes it. A judgement that fails or does not end has a verdict of its own. */
  private static String judge(Observation.Known observation) {
    try {
      return Recording.verdict(Judge.judge(observation));
    } catch (RuntimeException | LinkageError | StackOverflowError | Broken.TooLong broken) {
      return broken.getClass().getSimpleName();
    }
  }

  private static List<DiscoverySelector> classes(List<String> names) throws ClassNotFoundException {
    var classes = new ArrayList<DiscoverySelector>();
    for (String name : names) classes.add(selectClass(Class.forName(name)));
    return classes;
  }

  /** Runs tests and returns the names of those that fail. */
  private static List<String> run(List<DiscoverySelector> selected, boolean noting) {
    if (launcher == null) launcher = LauncherFactory.create();
    var failed = new ArrayList<String>();
    launcher.execute(LauncherDiscoveryRequestBuilder.request().selectors(selected).build(), new TestExecutionListener() {
      @Override
      public void executionStarted(TestIdentifier test) {
        if (!test.isTest()) return;
        Broken.asked = 0;
        if (noting) Broken.reached = new BitSet();
        else Broken.limit = 20 * askedByTest.getOrDefault(test.getUniqueId(), 1_000_000L) + 100_000;
      }

      @Override
      public void executionFinished(TestIdentifier test, TestExecutionResult result) {
        if (!test.isTest()) return;
        if (noting) {
          tests.put(test.getUniqueId(), Broken.reached);
          askedByTest.put(test.getUniqueId(), Broken.asked);
        }
        if (result.getStatus() != TestExecutionResult.Status.SUCCESSFUL) failed.add(test.getLegacyReportingName());
      }
    });
    return failed;
  }
}

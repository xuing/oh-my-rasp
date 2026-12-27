package io.ohmyrasp.agent.core;

import static org.junit.platform.engine.discovery.DiscoverySelectors.selectClass;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import org.junit.platform.engine.CancellationToken;
import org.junit.platform.engine.DiscoverySelector;
import org.junit.platform.engine.TestExecutionResult;
import org.junit.platform.engine.discovery.DiscoverySelectors;
import org.junit.platform.engine.discovery.UniqueIdSelector;
import org.junit.platform.launcher.Launcher;
import org.junit.platform.launcher.TestExecutionListener;
import org.junit.platform.launcher.TagFilter;
import org.junit.platform.launcher.TestIdentifier;
import org.junit.platform.launcher.core.LauncherDiscoveryRequestBuilder;
import org.junit.platform.launcher.core.LauncherExecutionRequestBuilder;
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
  /** More places than any judgement asks about, for a copy that has never seen the line unbroken. */
  private static final long ANY = 2_500_000;
  /** A test that asks about more places takes longer than all those together that ask about fewer. */
  private static final long QUICK = 10_000_000;
  /** For every unit test: the places it goes through, and what it takes ({@link Broken#taken}). */
  private static final Map<String, BitSet> tests = new LinkedHashMap<>();
  private static final Map<String, long[]> takenByTest = new LinkedHashMap<>();

  private Trial() {}

  /**
   * Judges every line and runs every test once, unbroken, and notes which places each goes through.
   *
   * @param lines recorded lines as {@link Recording#parse} gives them
   * @param testClasses the unit tests, by name
   * @return the verdict of every line, then the names of the tests that fail as they are
   */
  public static List<String> start(List<Map<String, Object>> lines, List<String> testClasses, int places) throws ClassNotFoundException {
    seen = Recording.observations(lines);
    verdicts = new String[seen.size()];
    askedByLine = new long[seen.size()];
    var reached = new ArrayList<List<Integer>>();
    for (int place = 0; place < places; place++) reached.add(new ArrayList<>());
    for (int line = 0; line < seen.size(); line++) {
      Broken.reached = new BitSet(places);
      Broken.begin();
      Observation.Known one = seen.get(line);
      verdicts[line] = judge(() -> one);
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
   * @return a unit test that fails, or null; then the first line that is judged differently, or -1
   */
  public static Object[] notices(int place) {
    forget();
    Broken.on = place;
    try {
      String failed = failing(tests.entrySet().stream().filter(each -> each.getValue().get(place)).map(Map.Entry::getKey).toList());
      int noticed = -1;
      for (int i = 0; i < linesAt[place].length && noticed < 0; i++) {
        int line = linesAt[place][i];
        Broken.begin(askedByLine[line]);
        if (!judge(() -> seen.get(line)).equals(verdicts[line])) noticed = line;
      }
      return new Object[] {failed, noticed};
    } finally {
      Broken.on = -1;
      Broken.begin();
    }
  }

  /** What each of the unit tests takes that go through the place. */
  public static Map<String, long[]> takenAt(int place) {
    var taken = new LinkedHashMap<String, long[]>();
    tests.forEach((test, places) -> {
      if (places.get(place)) taken.put(test, takenByTest.get(test));
    });
    return taken;
  }

  /** The first of these tests that fails, or null. Nearly every breakage makes a quick one fail, so the few long ones are only asked about the others. */
  private static String failing(Collection<String> asking) {
    for (boolean isLong : new boolean[] {false, true}) {
      List<UniqueIdSelector> some = asking.stream().filter(test -> takenByTest.get(test)[0] > QUICK == isLong).map(DiscoverySelectors::selectUniqueId).toList();
      List<String> failed = some.isEmpty() ? List.of() : run(some, false);
      if (!failed.isEmpty()) return failed.get(0);
    }
    return null;
  }

  /**
   * The judgement keeps the last texts that it took apart. What it made of a text before a place was broken, or while
   * another one was, would count for this one.
   */
  private static void forget() {
    for (Recent<?, ?> recent : List.of(Tokens.RECENT, Commands.RECENT, Start.RECENT)) recent.kept.remove();
    Arrays.fill(Glance.HEADERS, null);
  }

  /** All unit tests, and what each takes when nothing is broken, as {@link #start} found it. */
  public static Map<String, long[]> takenByTest() {
    return takenByTest;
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
   * @param taken the tests to ask, and what each took there
   */
  public static Object[] noticesFromStart(int place, List<Map<String, Object>> lines, List<String> unbroken, Map<String, long[]> taken) {
    takenByTest.putAll(taken);
    Broken.on = place;
    String failed = failing(takenByTest.keySet());
    int noticed = -1;
    for (int line = 0; line < lines.size() && noticed < 0; line++) {
      if (!verdict(lines.get(line)).equals(unbroken.get(line))) noticed = line;
    }
    return new Object[] {failed, noticed};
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
    Broken.begin();
    String verdict = judge(() -> observation);
    BitSet asking = Broken.reached;
    long asked = Broken.asked;
    Broken.reached = null;
    asking.and(wanted);
    var all = (BitSet) asking.clone();
    var others = (BitSet) asking.clone();
    others.and(atStart);
    asking.andNot(atStart);
    var noticed = new BitSet();
    for (int place = asking.nextSetBit(0); place >= 0; place = asking.nextSetBit(place + 1)) {
      Broken.on = -1;
      forget();
      Broken.on = place;
      Broken.begin(asked);
      if (!judge(() -> observation).equals(verdict)) noticed.set(place);
    }
    Broken.on = -1;
    Broken.begin();
    return new Object[] {verdict, noticed, others, all};
  }

  /** Breaks a place for good. For a copy that judges lines with {@link #verdict} and nothing else. */
  public static void breakAt(int place) {
    Broken.on = place;
  }

  public static String verdict(Map<String, Object> line) {
    Broken.begin(ANY);
    return judge(() -> Recording.observation(line));
  }

  /**
   * The verdict as a recording writes it. A judgement that fails or does not end has a verdict of its own, and so has one
   * that already fails while it reads the request.
   */
  private static String judge(Supplier<Observation.Known> observation) {
    try {
      return Recording.verdict(Judge.judge(observation.get()));
    } catch (RuntimeException | LinkageError | StackOverflowError | Broken.TooLong broken) {
      return broken.getClass().getSimpleName();
    }
  }

  private static List<DiscoverySelector> classes(List<String> names) throws ClassNotFoundException {
    var classes = new ArrayList<DiscoverySelector>();
    for (String name : names) classes.add(selectClass(Class.forName(name)));
    return classes;
  }

  /** Runs tests, without those that take long or depend on a clock, and returns the names of those that fail. */
  private static List<String> run(List<? extends DiscoverySelector> selected, boolean noting) {
    if (launcher == null) launcher = LauncherFactory.create();
    var failed = new ArrayList<String>();
    // Only the first test that notices a mutation is reported. All unbroken runs must finish.
    var stop = CancellationToken.create();
    boolean firstOnly = !noting && Broken.on >= 0;
    var request = LauncherDiscoveryRequestBuilder.request().selectors(selected).filters(TagFilter.excludeTags("thorough")).build();
    var listener = new TestExecutionListener() {
      @Override
      public void executionStarted(TestIdentifier test) {
        if (!test.isTest()) return;
        if (noting) {
          Broken.reached = null;
          forget();
          Broken.reached = new BitSet();
          Broken.begin();
        } else {
          Broken.begin(takenByTest.get(test.getUniqueId()));
        }
      }

      @Override
      public void executionFinished(TestIdentifier test, TestExecutionResult result) {
        if (!test.isTest()) return;
        if (noting) {
          tests.put(test.getUniqueId(), Broken.reached);
          takenByTest.put(test.getUniqueId(), Broken.taken());
        }
        if (result.getStatus() != TestExecutionResult.Status.SUCCESSFUL) {
          failed.add(test.getLegacyReportingName());
          if (firstOnly) stop.cancel();
        }
      }
    };
    launcher.execute(LauncherExecutionRequestBuilder.request(request).listeners(listener).cancellationToken(stop).build());
    return failed;
  }
}

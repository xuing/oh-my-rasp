package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Breakages.Breakage;
import java.io.IOException;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.function.Predicate;
import java.util.stream.Stream;

/**
 * The mutation check: {@code Mutation CORPUS UNNOTICED [REPORT]}. It breaks the judgement in every place where it decides
 * ({@link Breakages}) and asks for each breakage whether a unit test fails or a line of the corpus is judged differently.
 * A breakage that nobody notices is a part of the judgement that could change without any test saying so.
 *
 * <p>{@code UNNOTICED} lists the breakages that are known to go unnoticed, under the reason for each group. The check fails
 * when a breakage goes unnoticed that is not listed, and when a listed one is noticed or gone, so the list cannot grow
 * without somebody writing a line, and cannot keep a line that is no longer true.
 *
 * <p>With {@code -Donly=Decoded} it breaks only the places whose names begin like that, which takes much less time. With
 * {@code -Dshare=2/4} it breaks the second of four shares, so that four machines can do it together. The name of a place says to
 * which share it belongs, so every line of the list belongs to one as well.
 */
final class Mutation {
  /** It judges the corpus again itself, which this check does line by line. */
  private static final String REPLAY = "io.ohmyrasp.agent.core.CorpusTest";
  /**
   * The stack of a thread that judges with a broken judgement. A breakage may make a method call itself much deeper
   * than it should. With an ordinary stack that ends in an overflow or not, depending on what the JVM has compiled
   * by then; with this one it ends, and one that never ends runs into {@link Broken#limit} first.
   */
  static final long DEEP = 1L << 30;

  private Mutation() {}

  public static void main(String[] arguments) throws Exception {
    Path corpus = Path.of(arguments[0]);
    Path unnoticed = Path.of(arguments[1]);
    String only = System.getProperty("only", "");
    String share = System.getProperty("share", "1/1");
    Predicate<String> isAsked = selection(only, share);
    Path work = Files.createTempDirectory(Files.createDirectories(Path.of("build")), "broken-judgement");
    List<Breakage> all = Breakages.build(Path.of("src/main/java"), work.resolve("source"), work.resolve("classes"));
    List<Breakage> breakages = all.stream().filter(each -> isAsked.test(each.name())).toList();
    if (breakages.isEmpty()) throw new IllegalArgumentException("No mutations selected for prefix '" + only + "' in share " + share);
    var names = new ArrayList<String>();
    var lines = new ArrayList<Map<String, Object>>();
    for (Path file : recordings(corpus)) {
      int before = lines.size();
      Recording.read(file, line -> {
        if (line.again()) return;
        lines.add(line.json());
        names.add(corpus.relativize(file) + " line " + (lines.size() - before));
      });
    }
    List<String> tests = tests(Path.of("src/test/java"));
    String[] byTest = new String[all.size()];
    // null means the worker did not finish. Zero is the first recording and -1 is a completed miss.
    Integer[] byLine = new Integer[all.size()];

    var places = new ConcurrentLinkedQueue<Breakage>(breakages.stream().filter(each -> !each.atStart()).toList());
    var atStart = new ConcurrentLinkedQueue<Breakage>(breakages.stream().filter(Breakage::atStart).toList());
    var workers = new ArrayList<Thread>();
    var failures = new ConcurrentLinkedQueue<String>();
    for (int i = 0; i < Math.min(8, Runtime.getRuntime().availableProcessors()); i++) {
      boolean isFirst = i == 0;
      var worker = new Thread(null, () -> {
        try {
          var copy = new Copy(work.resolve("classes"));
          List<?> unbroken = (List<?>) copy.call("start", lines, tests, all.size());
          if (unbroken.size() > lines.size()) failures.add("unit tests fail before anything is broken: " + unbroken.subList(lines.size(), unbroken.size()));
          if (isFirst) {
            // A test that runs into a limit by itself would seem to notice everything.
            Object seems = ((Object[]) new Copy(work.resolve("classes")).call("noticesFromStart", -1, List.of(), List.of(), copy.call("takenByTest")))[0];
            if (seems != null) failures.add("a unit test notices something when nothing is broken: " + seems);
          }
          for (Breakage place; failures.isEmpty() && (place = places.poll()) != null; ) note(place, (Object[]) copy.call("notices", place.id()), byTest, byLine);
          for (Breakage place; failures.isEmpty() && (place = atStart.poll()) != null; ) {
            int[] through = (int[]) copy.call("linesAt", place.id());
            var asked = new ArrayList<Map<String, Object>>();
            var verdicts = new ArrayList<Object>();
            for (int line : through) {
              asked.add(lines.get(line));
              verdicts.add(unbroken.get(line));
            }
            Object[] noticed = (Object[]) new Copy(work.resolve("classes")).call("noticesFromStart", place.id(), asked, verdicts,
                Breakages.MARKED.get(place.id()) ? copy.call("takenAt", place.id()) : copy.call("takenByTest"));
            if ((Integer) noticed[1] >= 0) noticed[1] = through[(Integer) noticed[1]];
            note(place, noticed, byTest, byLine);
          }
        } catch (ReflectiveOperationException | IOException | RuntimeException failure) {
          failures.add(String.valueOf(failure.getCause() == null ? failure : failure.getCause()));
        }
      }, "judging", DEEP);
      worker.setUncaughtExceptionHandler((thread, failure) -> failures.add(failure.toString()));
      worker.start();
      workers.add(worker);
    }
    for (Thread worker : workers) worker.join();
    if (!failures.isEmpty()) throw new IllegalStateException(failures.peek());

    requireResults(breakages, byLine);
    long tested = breakages.stream().filter(each -> byTest[each.id()] != null).count();
    long replayed = breakages.stream().filter(each -> byLine[each.id()] >= 0).count();
    List<String> missed = breakages.stream().filter(each -> byTest[each.id()] == null && byLine[each.id()] < 0).map(Breakage::name).toList();
    System.out.printf("%d breakages of the judgement: the unit tests notice %d, the corpus (%d operations) notices %d, nobody notices %d%n",
        breakages.size(), tested, lines.size(), replayed, missed.size());
    if (arguments.length > 2) {
      var report = new ArrayList<String>();
      for (Breakage each : breakages) {
        report.add(each.name() + "\t" + (byTest[each.id()] == null ? "" : byTest[each.id()]) + "\t" + (byLine[each.id()] < 0 ? "" : names.get(byLine[each.id()])));
      }
      Files.write(Path.of(arguments[2]), report);
    }

    Map<String, String> known = known(unnoticed);
    known.keySet().removeIf(isAsked.negate());
    List<String> added = missed.stream().filter(name -> !known.containsKey(name)).toList();
    List<String> stale = known.keySet().stream().filter(name -> !missed.contains(name)).toList();
    added.forEach(name -> System.out.println("not noticed, and not listed: " + name));
    stale.forEach(name -> System.out.println("listed, but noticed now or gone: " + name));
    if (!added.isEmpty()) System.out.println("Write a test that fails for each new one, or list it in " + unnoticed + " under the reason why no verdict depends on it.");
    if (!stale.isEmpty()) System.out.println("Remove the stale lines from " + unnoticed + ".");
    if (!added.isEmpty() || !stale.isEmpty()) System.exit(1);
  }

  static Predicate<String> selection(String only, String share) {
    String[] parts = share.split("/", -1);
    if (parts.length != 2) throw new IllegalArgumentException("Expected share k/n, got " + share);
    int k = Integer.parseInt(parts[0]);
    int n = Integer.parseInt(parts[1]);
    if (k < 1 || k > n) throw new IllegalArgumentException("Expected 1 <= k <= n, got " + share);
    return name -> name.startsWith(only) && Math.floorMod(name.hashCode(), n) == k - 1;
  }

  static void requireResults(List<Breakage> selected, Integer[] byLine) {
    for (Breakage place : selected) {
      if (byLine[place.id()] == null) throw new IllegalStateException("Missing mutation result: " + place.name());
    }
  }

  private static void note(Breakage place, Object[] noticed, String[] byTest, Integer[] byLine) {
    byTest[place.id()] = (String) noticed[0];
    byLine[place.id()] = (Integer) noticed[1];
  }

  /** The listed breakages, each with the reason that stands above its group in a line that starts with {@code ==}. */
  static Map<String, String> known(Path unnoticed) throws IOException {
    var known = new LinkedHashMap<String, String>();
    String reason = "";
    for (String line : Files.readAllLines(unnoticed)) {
      if (line.startsWith("==")) reason = line.substring(2).trim();
      else if (!line.isBlank() && !line.startsWith("#")) known.put(line, reason);
    }
    return known;
  }

  static List<Path> recordings(Path directory) throws IOException {
    try (Stream<Path> files = Files.walk(directory)) {
      return files.filter(Recording::isRecording).sorted().toList();
    }
  }

  private static List<String> tests(Path sources) throws IOException {
    try (Stream<Path> files = Files.walk(sources)) {
      return files.map(file -> sources.relativize(file).toString()).filter(file -> file.endsWith("Test.java"))
          .map(file -> file.substring(0, file.length() - 5).replace('/', '.')).filter(name -> !name.equals(REPLAY)).sorted().toList();
    }
  }

  /** The changed classes and the tests' own, loaded apart from this process's, with {@link Trial} as the way in. */
  static final class Copy {
    private final Class<?> trial;
    private final Map<String, Method> methods = new HashMap<>();

    Copy(Path classes) throws IOException, ClassNotFoundException {
      URL tests = Mutation.class.getProtectionDomain().getCodeSource().getLocation();
      var apart = new ClassLoader(Mutation.class.getClassLoader()) {
        @Override
        protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
          if (name.startsWith("io.ohmyrasp.agent.core.")) throw new ClassNotFoundException(name);
          return super.loadClass(name, resolve);
        }
      };
      trial = new URLClassLoader(new URL[] {classes.toUri().toURL(), tests}, apart).loadClass("io.ohmyrasp.agent.core.Trial");
      for (Method method : trial.getMethods()) methods.put(method.getName(), method);
    }

    Object call(String name, Object... arguments) throws ReflectiveOperationException {
      Method method = methods.get(name);
      if (method == null) throw new NoSuchMethodException(name);
      // JUnit looks for its engines where the thread says.
      Thread.currentThread().setContextClassLoader(trial.getClassLoader());
      return method.invoke(null, arguments);
    }
  }
}

package io.ohmyrasp.agent.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Chooses the test classes of an application that together show every {@link Kind} of operation its complete suite
 * shows: {@code Classes RECORDING CHOSEN}. The live check then runs only these, and the complete suite runs once a week.
 *
 * <p>{@code RECORDING} is what a complete run with the recorder left: the operations, each with the test class that did
 * it, and {@code classes.tsv} with the seconds of every class. {@code CHOSEN} is the list, one class a line. A class that
 * is on the list stays on it, so a new recording can only add: the next class is always the one that shows the most new
 * kinds for its time, and an added class that the later ones made needless is dropped again. What is printed says what
 * was added, and that is what the weekly run reports.
 *
 * <p>{@code Classes RECORDING CHOSEN RERUN} changes nothing and checks the choice instead: {@code RERUN} is what a run
 * of only the chosen classes left, and the kinds that it did not show are printed.
 */
final class Classes {
  private Classes() {}

  public static void main(String[] arguments) throws IOException {
    Path recording = Path.of(arguments[0]);
    Path list = Path.of(arguments[1]);
    var kinds = new TreeMap<String, Set<String>>();
    var outsideTests = new HashSet<String>();
    read(recording, kinds, outsideTests);
    if (arguments.length > 2) {
      check(kinds, Files.readAllLines(list), Path.of(arguments[2]));
      return;
    }
    if (kinds.isEmpty()) {
      // The suite runs its tests in a way the recorder does not know. An empty list would run nothing.
      System.out.printf("%s: no operation of this recording names a test class; its complete suite stays%n", recording.toAbsolutePath().getParent().getFileName());
      return;
    }
    var seconds = new HashMap<String, Double>();
    for (String row : Files.readAllLines(recording.resolve("classes.tsv"))) seconds.put(row.split("\t")[0], Double.parseDouble(row.split("\t")[1]));
    double all = seconds.values().stream().mapToDouble(Double::doubleValue).sum();
    String name = recording.toAbsolutePath().getParent().getFileName().toString();
    // A build tool selects a class by the name in its reports. The tests of some classes are all in the nested classes of
    // their parent and stand there under the parent's name. Hibernate reports "Enhanced:" and the name without the package.
    var unknown = new TreeSet<>(kinds.keySet());
    unknown.removeIf(each -> seconds.containsKey(each) || seconds.keySet().stream().anyMatch(other -> other.endsWith(":" + each.substring(each.lastIndexOf('.') + 1))));
    if (!unknown.isEmpty()) System.out.printf("%s: the reports do not name %s, so the build tool cannot be told to run it%n", name, unknown);
    kinds.keySet().removeAll(unknown);

    var chosen = new TreeSet<String>();
    if (Files.exists(list)) Files.readAllLines(list).stream().filter(line -> !line.startsWith("#") && kinds.containsKey(line)).forEach(chosen::add);
    var shown = new HashSet<String>();
    chosen.forEach(each -> shown.addAll(kinds.get(each)));
    var wanted = new HashSet<String>();
    kinds.values().forEach(wanted::addAll);
    int total = wanted.size();
    wanted.removeAll(shown);
    var added = new ArrayList<String>();
    int lacking = wanted.size();
    long telling = wanted.stream().filter(Classes::isTelling).count();
    while (!wanted.isEmpty()) {
      String best = null;
      double most = 0;
      for (Map.Entry<String, Set<String>> each : kinds.entrySet()) {
        long more = each.getValue().stream().filter(wanted::contains).count();
        // A class that the reports do not time is taken to need a second. No class is free: starting it costs too.
        double worth = more / (seconds.getOrDefault(each.getKey(), 1.0) + 0.1);
        if (more > 0 && worth > most) {
          best = each.getKey();
          most = worth;
        }
      }
      chosen.add(best);
      added.add(best);
      wanted.removeAll(kinds.get(best));
    }
    var shownBy = new HashMap<String, Integer>();
    for (String each : chosen) kinds.get(each).forEach(kind -> shownBy.merge(kind, 1, Integer::sum));
    added.sort(Comparator.comparingDouble(each -> -seconds.getOrDefault(each, 1.0)));
    for (String each : List.copyOf(added)) {
      if (kinds.get(each).stream().anyMatch(kind -> shownBy.get(kind) == 1)) continue;
      kinds.get(each).forEach(kind -> shownBy.merge(kind, -1, Integer::sum));
      chosen.remove(each);
      added.remove(each);
    }

    double time = chosen.stream().mapToDouble(each -> seconds.getOrDefault(each, 1.0)).sum();
    var lines = new ArrayList<String>();
    lines.add("# The test classes of " + name + " that together show every kind of operation its complete suite shows.");
    lines.add("# Written by `gradle :core:choose` from a complete run with the recorder (docs/development/regression.md).");
    lines.add(String.format("# %d of %d classes, %.0f of %.0f seconds, %d kinds.", chosen.size(), kinds.size(), time, all, total));
    lines.addAll(chosen);
    Files.createDirectories(list.toAbsolutePath().getParent());
    Files.write(list, lines);
    outsideTests.removeAll(shown);
    System.out.printf("%s: %d of %d test classes show all %d kinds, in %.0f of %.0f seconds; %d more kinds happen outside every test class%n", name, chosen.size(), kinds.size(), total,
        time, all, outsideTests.size());
    if (lacking > 0 && added.size() < chosen.size()) {
      System.out.printf("%s: the choice lacked %d kinds that the complete suite shows, %d of them with somebody but the program in them; added %s%n", name, lacking, telling, added);
    }
  }

  /**
   * Whether somebody other than the program has a part in a kind: a request, content, or a verdict that names a choice.
   * The other kinds differ only in who called, and which class loads a type first changes from run to run. A list that
   * lacks one of those is no finding.
   */
  private static boolean isTelling(String kind) {
    String[] parts = kind.split(" \\| ");
    return parts[0].contains(" for ") || parts[0].contains(" in ") || !parts[1].equals("ALLOW");
  }

  /** The kinds that every test class of a recording showed, and those that happened while no test class ran. */
  private static void read(Path recording, Map<String, Set<String>> kinds, Set<String> outsideTests) throws IOException {
    for (Path file : Mutation.recordings(recording)) {
      Recording.read(file, line -> {
        String kind = Kind.of(line, line.verdict());
        // A nested class runs with the class it is in.
        if (line.test() == null) outsideTests.add(kind);
        else kinds.computeIfAbsent(line.test().replaceAll("\\$.*", ""), each -> new HashSet<>()).add(kind);
      });
    }
  }

  private static void check(Map<String, Set<String>> kinds, List<String> chosen, Path rerun) throws IOException {
    var wanted = new TreeSet<String>();
    var promised = new TreeSet<String>();
    kinds.forEach((type, shown) -> {
      wanted.addAll(shown);
      if (chosen.contains(type)) promised.addAll(shown);
    });
    var again = new TreeMap<String, Set<String>>();
    var shown = new HashSet<String>();
    read(rerun, again, shown);
    again.values().forEach(shown::addAll);
    int all = wanted.size();
    wanted.removeAll(shown);
    promised.removeAll(shown);
    System.out.printf("the complete suite showed %d kinds in its test classes; the run of the chosen classes showed all but %d, and %d of those the chosen classes had shown before%n",
        all, wanted.size(), promised.size());
    wanted.forEach(kind -> System.out.println("  not shown" + (promised.contains(kind) ? " this time: " : ": ") + kind));
  }
}

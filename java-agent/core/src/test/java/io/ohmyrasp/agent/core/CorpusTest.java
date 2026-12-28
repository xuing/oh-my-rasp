package io.ohmyrasp.agent.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ForkJoinPool;
import java.util.concurrent.ConcurrentSkipListSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Judges the corpus again: what real applications did in their own tests ({@code ordinary}) and what attacks on
 * vulnerable ones did ({@code attacks}), as {@link Corpus} kept it. No program runs for this, so it takes seconds and
 * runs with every build. What it cannot see is whether the agent still captures these operations; the live runs see that.
 *
 * <p>What the judgement is known to get wrong stands in {@code known-misses.toml}, each entry with its reason. A miss
 * that is not there fails here, and so does an entry that is none any more.
 */
final class CorpusTest {
  private static final Path CORPUS = Path.of("..", "corpus");
  private static final String REMAKE = "\nIf the judgement was changed on purpose, run `gradle :core:corpus` and read the difference of corpus/summary.txt.";

  private static final String DECOY = "a decoy hides it";

  private static final List<String> changed = Collections.synchronizedList(new ArrayList<>());
  /** What was found wrong: the file, and for ordinary work the kind of operation. */
  private static final Set<String> misses = new ConcurrentSkipListSet<>();
  private static final Map<String, String> examples = Collections.synchronizedMap(new LinkedHashMap<>());
  private static Map<String, String> known;
  private static int files;

  @BeforeAll
  static void judgeEveryFile() throws IOException, InterruptedException, ExecutionException {
    known = knownMisses(CORPUS.resolve("known-misses.toml"));
    List<Path> all = Mutation.recordings(CORPUS);
    files = all.size();
    // Four at a time, as on the machines that build this for everybody.
    var four = new ForkJoinPool(4);
    four.submit(() -> all.parallelStream().forEach(CorpusTest::judge)).get();
    four.shutdown();
  }

  private static void judge(Path file) {
      String name = CORPUS.relativize(file).toString().replace(".jsonl.gz", "");
      boolean attack = name.startsWith("attacks/");
      int[] count = new int[2];
      try {
        Recording.read(file, line -> {
          count[0]++;
          Observation.Known seen = line.seen();
          Verdict judged = Judge.judge(seen);
          String verdict = Recording.verdict(judged);
          String closely = Recording.verdict(Judge.judge(Seen.looksClosely(seen)));
          if (!verdict.equals(closely)) changed.add(name + " line " + count[0] + ": at a glance " + verdict + ", and " + closely + " when everything is taken apart\n    " + seen.operation());
          if (!verdict.equals(line.verdict())) changed.add(name + " line " + count[0] + ": was " + line.verdict() + ", is " + verdict + "\n    " + seen.operation());
          if (verdict.startsWith("BLOCK")) count[1]++;
          if (attack) {
            Request.Input decoy = seen.request() == null || judged.action() != Action.BLOCK ? null : Decoys.thatHides(seen, judged);
            if (decoy != null) miss(name + " | " + DECOY, "with " + decoy + ": " + seen.operation());
            return;
          }
          // Administrators do what the agent notes down. The verdict in the line says so, and it may not change unseen.
          boolean isEveryday = name.startsWith("everyday/");
          if (isEveryday ? verdict.startsWith("BLOCK") : !verdict.startsWith("ALLOW")) miss(name + " | " + Kind.of(line, verdict), String.valueOf(seen.operation()));
          // The people of a product were far away already, and who was near is another part of it.
          Verdict afar = isEveryday || judged.action() == Action.BLOCK ? judged : Judge.judge(fromAfar(seen));
          if (afar.action() == Action.BLOCK && afar != judged) miss(name + " | from afar: " + Kind.done(line) + " | " + afar.choice(), String.valueOf(seen.operation()));
          // What a request can be blamed for by chance says something about the judgement and little about the
          // application or whom it served then, so such a miss names only what is done.
          // What somebody asked for is his, whatever others happen to say.
          Chance.Blame blamed = judged.choice() != null ? null : Chance.blames(seen);
          if (blamed != null) miss("ordinary | by chance: " + Kind.done(line) + " | " + blamed.verdict().choice(), "a request that holds \"" + blamed.sent() + "\" and " + seen.operation());
        });
      } catch (IOException failure) {
        throw new UncheckedIOException(failure);
      }
      if (attack && count[1] == 0) miss(name, null);
  }

  /**
   * The same for a client somewhere else. Nearly every client of these recordings runs on the machine of the program,
   * and the judgement lets such a client do more, so without this the corpus would say little about everybody else.
   */
  private static Observation.Known fromAfar(Observation.Known seen) {
    if (!(seen.request() instanceof Request.Known sent)) return seen;
    var request = new Request.Known(sent.index(), sent.caller(), Request.From.FAR, sent.isAnswered(), sent.isCut(), sent.port(), sent.cause());
    return new Observation.Known(seen.operation(), seen.stack(), seen.silent(), request, seen.content(), seen.literals(), seen.runningLiterals(), seen.isUsual(), seen.isBrought());
  }

  private static void miss(String miss, String example) {
    misses.add(miss);
    if (example != null) examples.putIfAbsent(miss, example.length() > 400 ? example.substring(0, 400) + "..." : example);
  }

  @Test
  void aWorkerMustFinishEveryMutationInItsOwnShare() {
    var first = new Breakages.Breakage(0, "first", false);
    var last = new Breakages.Breakage(2, "last", true);
    Integer[] lines = {0, null, null};
    var selected = List.of(first, last);
    var failure = assertThrows(IllegalStateException.class, () -> Mutation.requireResults(selected, lines));
    assertTrue(failure.getMessage().contains(last.name()));
    lines[2] = -1;
    Mutation.requireResults(selected, lines);
  }

  @Test
  void everyMutationBelongsToExactlyOneValidShare() {
    for (String bad : List.of("0/6", "7/6", "1/0", "2/6/1", "1/", "x/6", "6")) {
      assertThrows(IllegalArgumentException.class, () -> Mutation.selection("", bad), bad);
    }
    for (String name : List.of("Order.price", "Customer.address", "Invoice.total")) {
      int matches = 0;
      for (int i = 1; i <= 6; i++) if (Mutation.selection("", i + "/6").test(name)) matches++;
      assertEquals(1, matches);
      assertEquals(name.startsWith("Order."), Mutation.selection("Order.", "1/1").test(name));
    }
  }

  @Test
  void onlyTheFramesAreSharedWithinOneBatch() {
    String call = "file shop.Order.total";
    Map<String, Object> order = Map.of("operation", "Resolve", "texts", List.of("shop.example"),
        "stack", List.of("jdk java.util.List.size", call, call));
    Map<String, Object> invoice = Map.of("operation", "Resolve", "texts", List.of("office.example"),
        "stack", List.of("jdk java.util.List.size", "!" + call, new String(call), "generated shop.Order.total"));
    var seen = Recording.observations(List.of(order, invoice));
    var first = seen.getFirst();
    var second = seen.getLast();
    assertEquals(3, first.stack().size());
    assertEquals(5, second.stack().size());
    assertSame(first.stack().get(1), first.stack().get(2));
    assertSame(first.stack().get(1), second.stack().get(3));
    assertNotSame(first.stack().get(1), Recording.observations(List.of(order)).getFirst().stack().get(1));
    assertEquals(Frame.Kind.PROGRAM, first.stack().get(1).kind());
    assertEquals(Frame.Kind.GENERATED, second.stack().getLast().kind());
    assertEquals("java.lang.reflect.Method.invoke", second.stack().get(1).toString());
    assertTrue(first.silent().isEmpty());
    assertEquals(Set.of("shop.Order > java.util.List.size"), second.silent());
  }

  @Test
  void thereIsACorpus() {
    assertTrue(files > 0, "no recordings in " + CORPUS.toAbsolutePath());
  }

  @Test
  void everyOperationIsJudgedAsWhenTheCorpusWasMade() {
    assertEquals(List.of(), changed.stream().sorted().limit(30).toList(), changed.size() + " operations are judged differently." + REMAKE);
  }

  /**
   * Nothing of ordinary work is blocked or recorded, by itself or for a word that a request happens to share with it, and
   * nothing would be blocked if the client were somewhere else. Nothing that people do with a product is blocked.
   */
  @Test
  void ordinaryWorkIsAllowed() {
    var found = new ArrayList<>(unlisted("ordinary"));
    found.addAll(unlisted("everyday/"));
    assertEquals(List.of(), found, "Ordinary work that is not allowed. Change the judgement, or list each in known-misses.toml with its reason.");
  }

  /** Every attack has an operation that is blocked. Which one, and by which choice, is what the test above holds still. */
  @Test
  void everyAttackIsStopped() {
    assertEquals(List.of(), unlisted("attacks/").stream().filter(miss -> !miss.contains(DECOY)).toList(), "Attacks in which no operation is blocked. Change the judgement, or list each in known-misses.toml with its reason.");
  }

  /** An attacker may add to a request what he likes. Nothing of that may make his attack look better than it does without. */
  @Test
  void nobodyHidesAnAttackBehindSomethingElse() {
    assertEquals(List.of(), unlisted("attacks/").stream().filter(miss -> miss.contains(DECOY)).toList());
  }

  @Test
  void everyKnownMissIsStillOne() {
    var stale = new TreeSet<>(known.keySet());
    stale.removeAll(misses);
    assertEquals(Set.of(), stale, "These are no misses any more. Remove them from known-misses.toml, and lower known_misses in scripts/ratchets.json.");
  }

  @Test
  void everyKnownMissHasAReason() {
    assertEquals(List.of(), known.entrySet().stream().filter(each -> each.getValue().isBlank()).map(Map.Entry::getKey).toList());
  }

  private static List<String> unlisted(String group) {
    return misses.stream().filter(miss -> miss.startsWith(group) && !known.containsKey(miss))
        .map(miss -> examples.containsKey(miss) ? miss + "\n    " + examples.get(miss) : miss).toList();
  }

  /**
   * The entries of {@code known-misses.toml}: {@code file}, {@code kind} for ordinary work and for a decoy, and {@code reason}. What a
   * request is blamed for by chance has the file {@code ordinary}, because it holds for every application.
   *
   * @return the reason of each miss, under the file and the kind as this test writes them
   */
  static Map<String, String> knownMisses(Path file) throws IOException {
    var known = new LinkedHashMap<String, String>();
    Pattern value = Pattern.compile("(file|kind|reason) = \"(.*)\"");
    var entry = new LinkedHashMap<String, String>();
    var lines = new ArrayList<>(Files.readAllLines(file));
    lines.add("[[miss]]");
    for (String line : lines) {
      Matcher named = value.matcher(line);
      if (named.matches()) {
        entry.put(named.group(1), named.group(2).replace("\\\"", "\"").replace("\\\\", "\\"));
      } else if (line.equals("[[miss]]")) {
        if (!entry.isEmpty()) known.put(entry.get("file") + (entry.containsKey("kind") ? " | " + entry.get("kind") : ""), entry.getOrDefault("reason", ""));
        entry.clear();
      } else if (!line.isBlank() && !line.startsWith("#")) {
        throw new IllegalArgumentException("known-misses.toml: " + line);
      }
    }
    return known;
  }
}

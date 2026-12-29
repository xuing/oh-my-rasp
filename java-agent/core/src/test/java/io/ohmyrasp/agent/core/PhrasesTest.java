package io.ohmyrasp.agent.core;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.BiConsumer;
import org.junit.jupiter.api.Test;

/**
 * People type words of SQL, commands and names of files into a field, and at the same moment the program makes the queries that it always
 * makes. Each line of src/test/resources/phrases.txt is looked for, by somebody whom nobody knows and by a stranger. Then the program makes
 * every query of the corpus and of statements.txt, and nobody tells the judge that its own code holds them, as when they come from a file.
 * Whatever is refused there is refused by chance. What else the programs do meets the phrases in {@link Chance}.
 *
 * <p>What still is stands in refused.txt. The number of its lines is the ceiling {@code refused_phrases} in scripts/ratchets.json, so it may
 * only get shorter.
 */
class PhrasesTest {
  private static final int SHORT = 100;
  /** They are read once, because the mutation check runs this for many breakages. */
  private static Set<Query> queries;

  record Example(String phrase, Request.Caller caller, Query query) {
    String description() {
      String dialect = query.language() == Language.SQL ? "" : query.language() + " | ";
      return phrase + " | " + caller + " | " + dialect + inOneLine(query.text());
    }
  }

  static Verdict judge(Query query, Index sent, Request.Caller caller) {
    var request = new Typed.Search(sent, caller);
    return Judge.judge(new Observation.Known(query, List.of(), Set.of(), request, null, List.of(), List.of(), false));
  }

  static void judgeEach(BiConsumer<Example, Verdict> result) throws IOException {
    List<String> phrases = lines("phrases.txt");
    if (phrases.isEmpty() || queries().isEmpty()) throw new IOException("empty query comparison");
    if (new LinkedHashSet<>(phrases).size() != phrases.size()) throw new IOException("duplicate search phrase");
    List<Index> sent = phrases.stream().map(Typed::search).toList();
    for (Query query : queries()) {
      for (int i = 0; i < sent.size(); i++) {
        for (Request.Caller caller : List.of(Request.Caller.STRANGER, Request.Caller.NOT_KNOWN)) {
          result.accept(new Example(phrases.get(i), caller, query), judge(query, sent.get(i), caller));
        }
      }
    }
  }

  @Test
  void aPhraseStopsNoQueryThatTheProgramMakesAnyway() throws IOException {
    var refused = new TreeMap<String, String>();
    judgeEach((example, verdict) -> {
      if (verdict.action() == Action.BLOCK && refused.putIfAbsent(example.description(), verdict.part()) != null) {
        throw new AssertionError("Two different refusals have the same description: " + example.description());
      }
    });
    List<String> listed = lines("refused.txt");
    Set<String> known = new LinkedHashSet<>(listed);
    assertEquals(listed.size(), known.size(), "duplicate refusal");
    var more = new TreeSet<>(refused.keySet());
    more.removeAll(known);
    known.removeAll(refused.keySet());
    assertEquals("", String.join("\n", more.stream().map(line -> line + "\n    for \"" + inOneLine(refused.get(line)) + '"').toList()),
        more.size() + " more queries are refused because somebody typed the phrase in front of them. Change the judgement.");
    assertEquals("", String.join("\n", known), "These are not refused any more. Take them out of refused.txt, and lower refused_phrases in scripts/ratchets.json.");
  }

  private static Set<Query> queries() throws IOException {
    if (queries != null) return queries;
    var found = new LinkedHashSet<Query>();
    for (Path file : Mutation.recordings(Path.of("..", "corpus"))) Recording.read(file, line -> { if (line.operation() instanceof Query query) found.add(query); });
    found.addAll(statements());
    return queries = found;
  }

  static List<Query> statements() throws IOException {
    return lines("statements.txt").stream().map(line -> new Query(line.replace("\\n", "\n").replace("\\t", "\t"), Language.SQL)).toList();
  }

  static List<String> lines(String resource) throws IOException {
    return Files.readAllLines(Path.of("src", "test", "resources", resource)).stream().filter(line -> !line.isBlank() && !line.startsWith("# ")).toList();
  }

  /** Of a long statement the beginning, and a number that tells it from others that begin alike. */
  private static String inOneLine(String text) {
    String line = text.strip().replaceAll("\\s+", " ");
    return line.length() <= SHORT ? line : line.substring(0, SHORT) + "... " + Integer.toHexString(line.hashCode());
  }
}

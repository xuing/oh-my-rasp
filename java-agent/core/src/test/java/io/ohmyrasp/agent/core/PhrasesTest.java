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
import org.junit.jupiter.api.Test;

/**
 * People type words of SQL, commands and names of files into a field, and at the same moment the program makes the queries that it always
 * makes. Each line of src/test/resources/phrases.txt is sent alone, by somebody whom nobody knows and by a stranger. Then the program makes
 * every query of the corpus and of statements.txt, and nobody tells the judge that its own code holds them, as when they come from a file.
 * Whatever is refused there is refused by chance.
 *
 * <p>What still is stands in refused.txt. The number of its lines is the ceiling {@code refused_phrases} in scripts/ratchets.json, so it may
 * only get shorter.
 */
class PhrasesTest {
  private static final int SHORT = 100;
  /** They are read once, because the mutation check runs this for many breakages. */
  private static Set<Query> queries;

  @Test
  void aPhraseStopsNoQueryThatTheProgramMakesAnyway() throws IOException {
    List<String> phrases = lines("phrases.txt");
    List<Index> sent = phrases.stream().map(phrase -> {
      var written = new Written();
      written.add("parameter q", phrase);
      return written.all();
    }).toList();
    // Each refusal as the list names it, and the piece of the query that was taken for the phrase.
    var refused = new TreeMap<String, String>();
    for (Query query : queries()) {
      for (int i = 0; i < sent.size(); i++) {
        for (Request.Caller caller : List.of(Request.Caller.NOT_KNOWN, Request.Caller.STRANGER)) {
          var request = new Request.Known(sent.get(i), caller, Request.From.FAR, false, false, 0, Request.Cause.NOT_KNOWN);
          Verdict verdict = Judge.judge(new Observation.Known(query, List.of(), Set.of(), request, null, List.of(), List.of(), false));
          if (verdict.action() == Action.BLOCK) refused.put(phrases.get(i) + " | " + caller + " | " + inOneLine(query.text()), verdict.part());
        }
      }
    }
    Set<String> known = new LinkedHashSet<>(lines("refused.txt"));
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
    for (String line : lines("statements.txt")) found.add(new Query(line.replace("\\n", "\n").replace("\\t", "\t"), Language.SQL));
    return queries = found;
  }

  private static List<String> lines(String resource) throws IOException {
    return Files.readAllLines(Path.of("src", "test", "resources", resource)).stream().filter(line -> !line.isBlank() && !line.startsWith("# ")).toList();
  }

  /** Of a long statement the beginning, and a number that tells it from others that begin alike. */
  private static String inOneLine(String text) {
    String line = text.strip().replaceAll("\\s+", " ");
    return line.length() <= SHORT ? line : line.substring(0, SHORT) + "... " + Integer.toHexString(line.hashCode());
  }
}

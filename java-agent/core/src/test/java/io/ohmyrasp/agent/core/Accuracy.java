package io.ohmyrasp.agent.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.StringJoiner;
import java.util.regex.Pattern;

/**
 * Re-evaluate data, never the programs in the recordings. The quality loop compares the identities of
 * cases, including both dialects of the same query. Only population fingerprints and row numbers leave
 * this process. A row number identifies a case only within one ordered population.
 */
final class Accuracy {
  private static final Pattern WRITE = Pattern.compile("(?i)\\s*(?:insert|update|delete|create|alter|drop)\\b");
  private static final Pattern READ = Pattern.compile("(?i)\\s*(?:select|with)\\b");

  private Accuracy() {}

  public static void main(String[] args) throws IOException {
    Group searches = new Group("searches");
    Group other = new Group("other_searches");
    Group writes = new Group("submitted_writes");
    Group reads = new Group("submitted_reads");
    Group controls = new Group("ordinary_controls");
    Group recorded = new Group("positive_recordings");
    Group decisions = new Group("reference_blocks");
    Group ordinary = new Group("ordinary_operations");
    Group everyday = new Group("everyday_operations");
    var independent = new HashSet<Query>();
    // Compare the same application statement under opposite assumptions about who supplied it.
    // Reads include constant connection checks, for which silence can be correct.
    for (Query query : PhrasesTest.statements()) {
      if (!independent.add(query)) throw new IOException("duplicate statement in statements.txt");
      Group submitted;
      if (WRITE.matcher(query.text()).lookingAt()) submitted = writes;
      else if (READ.matcher(query.text()).lookingAt()) submitted = reads;
      else throw new IOException("unclassified statement in statements.txt");
      var caller = Request.Caller.STRANGER;
      submitted.add(PhrasesTest.judge(query, Typed.search(query.text()), caller).action(),
          caller.name(), query.language().name(), query.text());
    }
    Path root = Path.of("../corpus");
    for (Path file : Mutation.recordings(root)) {
      String name = root.relativize(file).toString().replace('\\', '/');
      String source = hex(sha().digest(Files.readAllBytes(file)));
      Group operations = switch (root.relativize(file).getName(0).toString()) {
        case "ordinary" -> ordinary;
        case "everyday" -> everyday;
        case "attacks" -> null;
        default -> throw new IOException("unclassified recording: " + file);
      };
      var sample = new RecordingResult();
      Recording.read(file, line -> {
        if (line.again()) throw new IllegalStateException("abbreviated operation: " + file);
        Observation.Known seen = line.seen();
        Action action = Judge.judge(seen).action();
        sample.lines++;
        if (operations != null) {
          operations.add(action, name, source, Integer.toString(sample.lines));
          if (seen.operation() instanceof Query query) independent.add(query);
        } else {
          if (action.compareTo(sample.strongest) > 0) sample.strongest = action;
          // An unrelated block in the same recording must not mask a lost decision.
          if (line.verdict().startsWith("BLOCK ")) decisions.add(action, name, source, Integer.toString(sample.lines));
        }
      }, true);
      if (sample.lines == 0) throw new IOException("empty recording: " + file);
      if (operations == null) recorded.add(sample.strongest, name, source);
    }
    OrdinaryTest.judgeEach((key, verdict) -> controls.add(verdict.action(), key));
    PhrasesTest.judgeEach((example, verdict) -> {
      // A query seen only in positive recordings has no independent ordinary provenance.
      Query query = example.query();
      Group group = independent.contains(query) ? searches : other;
      group.add(verdict.action(), example.caller().name(), example.phrase(), query.language().name(), query.text());
    });
    for (Group group : List.of(searches, other, controls, writes, reads, recorded, decisions, ordinary, everyday)) group.print();
  }

  private static final class RecordingResult {
    int lines;
    Action strongest = Action.ALLOW;
  }

  /** Length-prefixed fields keep case boundaries independent of any separator in the input. */
  private static final class Group {
    private final MessageDigest population = sha();
    private final StringJoiner blocked = new StringJoiner(",", "[", "]");
    private final StringJoiner recorded = new StringJoiner(",", "[", "]");
    private final String name;
    private int total;

    Group(String name) {
      this.name = name;
    }

    private void number(int n) {
      for (int shift = 24; shift >= 0; shift -= 8) population.update((byte) (n >>> shift));
    }

    void add(Action action, String... fields) {
      number(fields.length);
      for (String field : fields) {
        byte[] bytes = field.getBytes(StandardCharsets.UTF_8);
        number(bytes.length);
        population.update(bytes);
      }
      total++;
      if (action == Action.BLOCK) blocked.add(Integer.toString(total));
      if (action == Action.RECORD) recorded.add(Integer.toString(total));
    }

    void print() {
      if (total == 0) throw new IllegalStateException("empty group: " + name);
      System.out.printf("DECISIONS-v1\t%s\t%d\t%s\t%s\t%s%n", name, total, hex(population.digest()), blocked, recorded);
    }
  }

  private static MessageDigest sha() {
    try {
      return MessageDigest.getInstance("SHA-256");
    } catch (NoSuchAlgorithmException e) {
      throw new AssertionError(e);
    }
  }

  private static String hex(byte[] bytes) {
    return HexFormat.of().formatHex(bytes);
  }
}

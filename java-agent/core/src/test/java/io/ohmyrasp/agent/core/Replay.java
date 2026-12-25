package io.ohmyrasp.agent.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.atomic.LongAdder;
import java.util.stream.Stream;

/**
 * Judges recorded operations again and prints every kind that is not allowed: {@code Replay DIRECTORY...}. A change of
 * the algorithm shows its effect on what real applications do within seconds, without running them.
 */
final class Replay {
  private static final class Seen {
    long count;
    String example;
  }

  public static void main(String[] directories) throws IOException {
    for (String directory : directories) {
      var kinds = new TreeMap<String, Seen>();
      var total = new LongAdder();
      var changed = new LongAdder();
      try (Stream<Path> files = Files.walk(Path.of(directory))) {
        files.filter(Recording::isRecording).toList().parallelStream().forEach(file -> {
          try {
            Recording.read(file, line -> {
              if (line.again()) return;
              Observation.Known seen = line.seen();
              String before = line.verdict();
              Verdict verdict = Judge.judge(seen);
              total.increment();
              String now = verdict.action() + (verdict.choice() == null ? "" : " " + verdict.choice() + " " + verdict.author());
              boolean same = verdict.action() == Action.ALLOW ? before.startsWith("ALLOW") : before.startsWith(now);
              if (!same) changed.increment();
              if (verdict.action() != Action.ALLOW) note(kinds, seen, verdict, now);
            });
          } catch (IOException failure) {
            throw new UncheckedIOException(failure);
          }
        });
      }
      System.out.printf("%s: %d operations, %d judged differently than when recorded%n", Path.of(directory).getFileName(), total.sum(), changed.sum());
      kinds.entrySet().stream().sorted(Map.Entry.comparingByValue((a, b) -> Long.compare(b.count, a.count)))
          .forEach(kind -> System.out.printf("  %6d %s%n%s", kind.getValue().count, kind.getKey(), kind.getValue().example));
    }
  }

  private static void note(Map<String, Seen> kinds, Observation.Known seen, Verdict verdict, String now) {
    List<String> callers = seen.stack().stream().filter(frame -> frame.kind() != Frame.Kind.PLATFORM)
        .map(frame -> frame.toString().replaceAll("0x[0-9a-f]+", "")).limit(4).toList();
    String kind = now + " | " + seen.operation().getClass().getSimpleName() + " | " + String.join(" < ", callers.subList(0, Math.min(2, callers.size())));
    synchronized (kinds) {
      Seen known = kinds.computeIfAbsent(kind, _ -> new Seen());
      if (known.count++ > 0) return;
      known.example = "           " + cut(seen.operation().texts().toString(), 200) + "\n           part " + cut(verdict.part(), 100)
          + (verdict.place() == null ? "" : " from " + verdict.place()) + (seen.content() == null ? "" : ", content " + seen.content().kind() + " " + cut(String.valueOf(seen.content().text()), 80))
          + (seen.request() == null ? "" : ", in a request by " + seen.request().caller()) + "\n           " + cut(String.join(" < ", callers), 260) + "\n";
    }
  }

  private static String cut(String text, int most) {
    String line = text.replace('\n', ' ');
    return line.length() <= most ? line : line.substring(0, most) + "…";
  }
}

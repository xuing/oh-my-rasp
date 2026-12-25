package io.ohmyrasp.agent.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Looks for operations that an ordinary request would be blamed for only because both happen to contain the same word:
 * {@code Chance DIRECTORY...}. Every recorded operation is judged once for each word, name and path in its texts, as if a
 * stranger's request had brought just that.
 */
final class Chance {
  private static final Pattern WORD = Pattern.compile("[\\p{L}\\p{N}_]{2,}");
  private static final Pattern NAME = Pattern.compile("[\\p{L}\\p{N}_][\\p{L}\\p{N}_.@-]+[\\p{L}\\p{N}_]");
  private static final Pattern PATH = Pattern.compile("(?:/[\\p{L}\\p{N}_.-]+){1,}");

  private static final class Blamed {
    long operations;
    String example;
  }

  public static void main(String[] directories) throws IOException {
    var kinds = new TreeMap<String, Blamed>();
    Set<String> known = ConcurrentHashMap.newKeySet();
    var operations = new LongAdder();
    var requests = new LongAdder();
    for (String directory : directories) {
      try (Stream<Path> files = Files.walk(Path.of(directory))) {
        files.filter(Recording::isRecording).toList().parallelStream().forEach(file -> {
          try {
            Recording.read(file, line -> {
              if (line.again()) return;
              Observation.Known seen = line.seen();
              if (!known.add(seen.operation().toString().replaceAll("[0-9]+", "0"))) return;
              operations.increment();
              for (String text : ordinary(seen.operation())) {
                requests.increment();
                var request = new Request.Known(List.of(new Request.Input("parameter q", text)), Request.Caller.STRANGER, Request.From.FAR);
                Verdict verdict = Judge.judge(new Observation.Known(seen.operation(), seen.stack(), seen.silent(), request, null, seen.literals()));
                if (verdict.action() != Action.BLOCK || verdict.author() != Author.OUTSIDE) continue;
                note(kinds, seen.operation(), verdict, text);
                return;
              }
            });
          } catch (IOException failure) {
            throw new UncheckedIOException(failure);
          }
        });
      }
    }
    System.out.printf("%d different operations, %d requests%n", operations.sum(), requests.sum());
    kinds.entrySet().stream().sorted(Map.Entry.comparingByValue((a, b) -> Long.compare(b.operations, a.operations)))
        .forEach(kind -> System.out.printf("%7d %s%n        %s%n", kind.getValue().operations, kind.getKey(), kind.getValue().example));
  }

  /** What people send to a program that also uses these words: single words, names and paths. */
  private static Set<String> ordinary(Operation operation) {
    var found = new LinkedHashSet<String>();
    for (String text : operation.texts()) {
      String start = text.substring(0, Math.min(text.length(), 2000));
      for (Pattern shape : List.of(WORD, NAME, PATH)) shape.matcher(start).results().forEach(each -> { if (found.size() < 200) found.add(each.group()); });
    }
    return found;
  }

  private static void note(Map<String, Blamed> kinds, Operation operation, Verdict verdict, String text) {
    String shape = WORD.matcher(text).matches() ? "word" : PATH.matcher(text).matches() ? "path" : "name";
    String kind = operation.getClass().getSimpleName() + " " + verdict.choice() + " by a " + (verdict.text().equals(text) ? "whole " : "") + shape;
    synchronized (kinds) {
      Blamed blamed = kinds.computeIfAbsent(kind, _ -> new Blamed());
      if (blamed.operations++ == 0) blamed.example = text + "   in   " + (verdict.text().length() > 200 ? verdict.text().substring(0, 200) : verdict.text()).replace('\n', ' ');
    }
  }
}

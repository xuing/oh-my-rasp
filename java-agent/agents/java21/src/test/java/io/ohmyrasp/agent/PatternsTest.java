package io.ohmyrasp.agent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.hook.KnownVulnerabilities;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.lang.management.ThreadMXBean;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * A client decides what our patterns read. One that starts again wherever a word comes once more needs the square of the time for
 * twice the text, and one that calls itself for each character uses up the stack. So each pattern of the agent gets long texts
 * here, made of what it looks for itself.
 */
class PatternsTest {
  private static final ThreadMXBean CLOCK = ManagementFactory.getThreadMXBean();
  private static final int LENGTH = 1 << 14;
  /** A pattern that reads such a text once or a few times needs about a hundredth of this. */
  private static final long MOST_MILLIS = 40;
  private static final String ARGUMENTS = "(?:[^()]|\\((?:[^()]|\\([^()]*\\))*\\))*";
  private static final List<Path> SOURCES = List.of(Path.of("src/main/java"), Path.of("../../core/src/main/java"), Path.of("../../shared/src/main/java"));
  private static final Pattern LITERAL = Pattern.compile("(?:[^\\\\\\[\\](){}*+?|^$.]|\\\\[^\\p{Alnum}])+");
  private static final List<String> SIGNS = List.of(" ", "a", "0", "'", "\"", "\\", "/", "<", ">", "&", "=", ".", "-", "(", ")", "[", "{", "$", "#", "%", ":", ";", ",", "\n", "/*", "\\u0000", "a ", "a.", "a=");

  /** The patterns of each class, with whether they only have to fit a whole text. */
  private static Map<Pattern, Boolean> patterns() throws IOException, ReflectiveOperationException {
    var patterns = new LinkedHashMap<Pattern, Boolean>();
    for (Path sources : SOURCES) {
      List<Path> files;
      try (Stream<Path> all = Files.walk(sources)) {
        files = all.filter(file -> file.toString().endsWith(".java")).sorted().toList();
      }
      for (Path file : files) {
        String source = Files.readString(file);
        if (!source.contains("Pattern.compile(")) continue;
        String name = sources.relativize(file).toString();
        collect(Class.forName(name.substring(0, name.length() - 5).replace('/', '.')), source, patterns);
      }
    }
    return patterns;
  }

  private static void collect(Class<?> type, String source, Map<Pattern, Boolean> patterns) throws ReflectiveOperationException {
    for (Field field : type.getDeclaredFields()) {
      if (!Modifier.isStatic(field.getModifiers()) || field.getType() != Pattern.class) continue;
      field.setAccessible(true);
      patterns.put((Pattern) field.get(null), !isSearchedFor(field.getName(), source));
    }
    for (Class<?> inner : type.getDeclaredClasses()) collect(inner, source, patterns);
  }

  /** Whether the class looks for the pattern anywhere in a text, itself or with a matcher that it keeps under a name. */
  private static boolean isSearchedFor(String name, String source) {
    if (Pattern.compile("\\b" + name + "\\.(?!matcher|pattern)|\\b" + name + "\\.matcher\\(" + ARGUMENTS + "\\)(?:\\.region\\(" + ARGUMENTS + "\\))?\\.(?:find|results|replace)").matcher(source).find()) return true;
    for (Matcher kept = Pattern.compile("(\\w+) = " + name + "\\.matcher\\(").matcher(source); kept.find(); ) if (source.contains(kept.group(1) + ".find(")) return true;
    return false;
  }

  /** What the pattern looks for, alone and with a sign behind it or in front of it. */
  private static Set<String> pieces(Pattern pattern) {
    var pieces = new LinkedHashSet<>(SIGNS);
    for (Matcher literal = LITERAL.matcher(pattern.pattern()); literal.find(); ) {
      String piece = literal.group().replaceAll("\\\\(.)", "$1");
      if (piece.length() > 40) continue;
      pieces.add(piece);
      for (String sign : List.of(" ", "a", "\"", "/", "(", "\\")) {
        pieces.add(piece + sign);
        pieces.add(sign + piece);
      }
    }
    return pieces;
  }

  private static String slow(Pattern pattern, boolean fits, String piece) {
    String text = piece.repeat(LENGTH / piece.length());
    long needed = Long.MAX_VALUE;
    // The time of this thread, not that of a machine that does other things. The first rounds are slower.
    for (int i = 0; i < 5 && needed > MOST_MILLIS; i++) {
      long started = CLOCK.getCurrentThreadCpuTime();
      try {
        Matcher matcher = pattern.matcher(text);
        if (fits) matcher.matches();
        else while (matcher.find()) {}
      } catch (StackOverflowError deep) {
        return "uses up the stack";
      }
      needed = (CLOCK.getCurrentThreadCpuTime() - started) / 1_000_000;
    }
    return needed > MOST_MILLIS ? "needs " + needed + " ms" : null;
  }

  @Test
  void noPatternKeepsTheServerBusy() throws Exception {
    Map<Pattern, Boolean> patterns = patterns();
    for (Pattern each : KnownVulnerabilities.patterns()) patterns.put(each, true);
    assertTrue(patterns.size() > 100, "only " + patterns.size() + " patterns found");
    var found = new ArrayList<String>();
    patterns.entrySet().parallelStream().forEach(each -> {
      for (String piece : pieces(each.getKey())) {
        String slow = slow(each.getKey(), each.getValue(), piece);
        if (slow == null) continue;
        synchronized (found) {
          found.add(each.getKey() + "\n    " + slow + " for " + LENGTH + " characters of \"" + piece + '"');
        }
        return;
      }
    });
    assertEquals("", String.join("\n", found));
  }
}

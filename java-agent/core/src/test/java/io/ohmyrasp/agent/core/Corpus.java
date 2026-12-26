package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Breakages.Breakage;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPOutputStream;

/**
 * Makes the corpus: {@code Corpus CORPUS [RAW...]}. The corpus is what real programs did, as the recorder wrote it, cut
 * down to what a test can judge again on every build: {@code ordinary/APPLICATION.jsonl.gz} from the test suites of
 * applications, {@code everyday/PRODUCT.jsonl.gz} from what the people of a product do with it, {@code attacks/SCENARIO.jsonl.gz}
 * from attacks on vulnerable ones, and {@code summary.txt}, which says in words what the files hold. A reviewer reads the
 * difference of the summary.
 *
 * <p>Every recording below a {@code RAW} directory replaces the file of its application, product or scenario. A directory
 * {@code NAME/record} is ordinary work of NAME, a directory {@code everyday/NAME} is what people did with NAME, and a directory
 * {@code vulhub-NAME-protected} is the attack NAME. Files of the corpus that get no new recording are judged again and keep
 * their lines, so the command without {@code RAW} is what one runs after a change of the judgement.
 *
 * <p>Of a recording it keeps {@value #EXAMPLES} examples of every {@link Kind}, which has the verdict in it, and the
 * first operation that notices each breakage of the judgement ({@link Breakages}). A breakage that {@value #ENOUGH}
 * operations went through without a difference is asked about only by examples of a new kind from then on: to ask every
 * operation about every breakage takes hours for a large recording and found a handful more. Each kept line holds the
 * verdict of the day; {@code CorpusTest} compares.
 *
 * <p>Two things are changed in a line. The name below /home or /Users becomes "user", the name of the machine that
 * makes the corpus becomes "host", and what looks like a secret is left out. A text longer than {@value #LONG} characters is cut to that, and a request with more than {@value #MANY}
 * texts to its first, when the verdict stays the same: an uploaded file of megabytes says no more than its start.
 */
final class Corpus {
  private static final List<String> GROUPS = List.of("ordinary", "everyday", "attacks");
  static final int EXAMPLES = 2;
  static final int ENOUGH = 300;
  static final int LONG = 4000;
  static final int MANY = 40;
  private static final Pattern ATTACK = Pattern.compile("(?:.*-)?vulhub-(.+)-protected");
  /** What a secret looks like. A recording is of test suites and of attacks that are public, but nobody checks each line. */
  private static final Pattern HOME = Pattern.compile("(/home/|/Users/)[^/\\\\\"':;,\\s]+");
  private static final Pattern SECRET = Pattern.compile("gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\\w{20,}|AKIA[A-Z0-9]{16}|sk-[A-Za-z0-9_-]{24,}"
      + "|xox[abprs]-[\\w-]{10,}|eyJ[\\w-]{8,}\\.eyJ[\\w-]{8,}\\.[\\w-]*|-----BEGIN [A-Z ]*PRIVATE KEY-----[^-]*");

  /** One file of the corpus: what it is made from, and what came of it. */
  private static final class Made {
    final List<Path> from = new ArrayList<>();
    boolean raw;
    long recorded;
    /** How many operations the judgement of today judges differently than the one that ran when they were recorded. */
    long changed;
    final List<String> kept = new ArrayList<>();
    final Map<String, Integer> kinds = new HashMap<>();
    final Map<String, Integer> verdicts = new TreeMap<>();
    /** Every kind of operation in which somebody decided something: how often it was recorded, and the first of them. */
    final Map<String, Integer> decided = new TreeMap<>();
    final Map<String, String> first = new HashMap<>();
    final BitSet noticed = new BitSet();
    final BitSet noticedByExamples = new BitSet();
    /** How many operations each breakage was asked about, and the breakages with enough of them. */
    final int[] asked;
    final BitSet askedEnough = new BitSet();

    Made(int breakages) {
      asked = new int[breakages];
    }
  }

  private final List<Breakage> breakages;
  private final Path classes;
  private final Mutation.Copy[] fromStart;
  private final BitSet atStart = new BitSet();
  private final ThreadLocal<Mutation.Copy> copies = new ThreadLocal<>();
  private final String host;

  private Corpus(Path work) throws IOException, ReflectiveOperationException {
    classes = work.resolve("classes");
    breakages = Breakages.build(Path.of("src/main/java"), work.resolve("source"), classes);
    fromStart = new Mutation.Copy[breakages.size()];
    for (Breakage each : breakages) {
      if (!each.atStart()) continue;
      atStart.set(each.id());
      fromStart[each.id()] = new Mutation.Copy(classes);
      fromStart[each.id()].call("breakAt", each.id());
    }
    host = InetAddress.getLocalHost().getHostName();
  }

  public static void main(String[] arguments) throws Exception {
    Path corpus = Path.of(arguments[0]);
    var maker = new Corpus(Files.createTempDirectory(Files.createDirectories(Path.of("build")), "broken-judgement"));
    int breakages = maker.breakages.size();
    var files = new TreeMap<String, Made>();
    for (String group : GROUPS) {
      if (!Files.isDirectory(corpus.resolve(group))) continue;
      for (Path file : Mutation.recordings(corpus.resolve(group))) {
        files.computeIfAbsent(group + "/" + file.getFileName().toString().replace(".jsonl.gz", ""), name -> new Made(breakages)).from.add(file);
      }
    }
    Map<String, Long> recorded = recordedBefore(corpus.resolve("summary.txt"));
    files.forEach((name, made) -> made.recorded = recorded.getOrDefault(name, 0L));
    for (String raw : List.of(arguments).subList(1, arguments.length)) {
      for (Path file : Mutation.recordings(Path.of(raw))) {
        String directory = file.getParent().getFileName().toString();
        String above = file.toAbsolutePath().getParent().getParent().getFileName().toString();
        Matcher attack = ATTACK.matcher(directory);
        String name = attack.matches() ? "attacks/" + attack.group(1) : directory.equals("record") ? "ordinary/" + above : above.equals("everyday") ? "everyday/" + directory : null;
        if (name == null) throw new IllegalArgumentException(file + " lies neither in NAME/record nor in everyday/NAME nor in vulhub-NAME-protected: is it an attack or ordinary work?");
        Made made = files.computeIfAbsent(name, each -> new Made(breakages));
        if (!made.raw) made.from.clear();
        made.raw = true;
        made.from.add(file);
      }
    }

    ExecutorService workers = Executors.newFixedThreadPool(Math.min(8, Runtime.getRuntime().availableProcessors()),
        work -> new Thread(null, work, "judging", Mutation.DEEP));
    var waiting = new ArrayList<Future<?>>();
    files.forEach((name, made) -> waiting.add(workers.submit(() -> {
      maker.make(made);
      Path file = corpus.resolve(name + ".jsonl.gz");
      Files.createDirectories(file.getParent());
      try (var out = new GZIPOutputStream(Files.newOutputStream(file), 1 << 16)) {
        for (String line : made.kept) out.write((line + "\n").getBytes(StandardCharsets.UTF_8));
      }
      if (made.raw) {
        System.out.printf("%s: %d operations recorded, %d judged differently than then, they notice %d breakages; %d kept, they notice %d; %d examples of %d kinds alone notice %d%n",
            name, made.recorded, made.changed, made.noticed.cardinality(), made.kept.size(), made.noticed.cardinality(),
            made.kinds.values().stream().mapToInt(count -> Math.min(count, EXAMPLES)).sum(), made.kinds.size(), made.noticedByExamples.cardinality());
      }
      return null;
    })));
    try {
      for (Future<?> each : waiting) each.get();
    } finally {
      workers.shutdownNow();
    }
    Files.write(corpus.resolve("summary.txt"), maker.summary(files));
  }

  /** Reads the recordings of one file, judges every line, and keeps what the class comment says. */
  private void make(Made made) throws IOException, ReflectiveOperationException {
    if (copies.get() == null) copies.set(new Mutation.Copy(classes));
    Mutation.Copy copy = copies.get();
    if (made.raw) made.recorded = 0;
    for (Path file : made.from) {
      Recording.read(file, line -> {
        if (line.again()) return;
        try {
          if (made.raw) made.recorded++;
          Map<String, Object> json = shortened(copy, changed(line.json(), this::withoutPrivate));
          var wanted = new BitSet();
          wanted.set(0, breakages.size());
          wanted.andNot(made.noticed);
          wanted.andNot(made.askedEnough);
          Object[] looked = (Object[]) copy.call("look", json, wanted, atStart);
          ((BitSet) looked[3]).stream().forEach(place -> { if (++made.asked[place] == ENOUGH) made.askedEnough.set(place); });
          String verdict = (String) looked[0];
          BitSet noticed = (BitSet) looked[1];
          fromStart(json, verdict, (BitSet) looked[2], noticed);
          // A text that was cut stands cut in the verdict too. Then only what was decided can be compared.
          boolean cut = !json.get("texts").equals(line.json().get("texts")) || !String.valueOf(json.get("request")).equals(String.valueOf(line.json().get("request")));
          if (line.verdict() != null && !(cut ? decision(verdict).equals(decision(line.verdict())) : verdict.equals(line.verdict()))) made.changed++;
          String kind = Kind.of(new Recording.Line(json), verdict);
          boolean example = made.kinds.merge(kind, 1, Integer::sum) <= EXAMPLES;
          if (example && made.raw) {
            // What the examples would notice by themselves, to say what the breakages add. They are asked about everything.
            wanted.set(0, breakages.size());
            wanted.andNot(made.noticedByExamples);
            looked = (Object[]) copy.call("look", json, wanted, atStart);
            fromStart(json, verdict, (BitSet) looked[2], (BitSet) looked[1]);
            made.noticedByExamples.or((BitSet) looked[1]);
            noticed.or((BitSet) looked[1]);
          }
          made.noticed.or(noticed);
          if (made.raw && !example && noticed.isEmpty()) return;
          // The summary counts what is kept, so that it says the same when the corpus is made again from itself.
          made.verdicts.merge(json.get("operation") + " " + verdict.split(" ")[0], 1, Integer::sum);
          if (!verdict.equals("ALLOW") && made.decided.merge(kind, 1, Integer::sum) == 1) {
            made.first.put(kind, cut(String.valueOf(json.get("texts")), 140) + "\n      decided by: " + cut(decidedBy(verdict), 80));
          }
          json.put("verdict", verdict);
          made.kept.add(Recording.write(json));
        } catch (ReflectiveOperationException failure) {
          throw new IllegalStateException(failure);
        }
      });
    }
  }

  /** Asks the copies that are broken from their start, each about the breakage it has. */
  private void fromStart(Map<String, Object> json, String verdict, BitSet asking, BitSet noticed) throws ReflectiveOperationException {
    for (int place = asking.nextSetBit(0); place >= 0; place = asking.nextSetBit(place + 1)) {
      if (!verdict.equals(fromStart[place].call("verdict", json))) noticed.set(place);
    }
  }

  private static String decidedBy(String verdict) {
    String[] words = verdict.split(" ", 4);
    return words.length < 4 ? "" : words[3];
  }

  /**
   * A text without the name of whoever recorded it and without what looks like a secret. The name of a person is the
   * directory below /home or /Users wherever the recording was made, so every such name becomes "user". The name of
   * the machine is known only for the machine this runs on.
   */
  private String withoutPrivate(String text) {
    if (text.contains("/home/") || text.contains("/Users/")) text = HOME.matcher(text).replaceAll("$1user");
    if (host.length() > 3 && text.contains(host)) text = text.replace(host, "host");
    return text.length() >= 20 && SECRET.matcher(text).find() ? SECRET.matcher(text).replaceAll("secret-left-out") : text;
  }

  /** The line with its long texts cut, when the judgement decides the same without the rest. */
  private static Map<String, Object> shortened(Mutation.Copy copy, Map<String, Object> json) throws ReflectiveOperationException {
    Map<String, Object> cut = changed(json, text -> text.length() <= LONG ? text : text.substring(0, LONG));
    if (cut.get("request") instanceof Map<?, ?> request && request.get("sent") instanceof List<?> sent && sent.size() > MANY) {
      @SuppressWarnings("unchecked")
      var fewer = (Map<String, Object>) request;
      fewer.put("sent", new ArrayList<>(sent.subList(0, MANY)));
    }
    if (cut.equals(json)) return json;
    return decision((String) copy.call("verdict", json)).equals(decision((String) copy.call("verdict", cut))) ? cut : json;
  }

  /** The action, the choice and the author of a verdict, without the text that decided. */
  private static List<String> decision(String verdict) {
    String[] words = verdict.split(" ");
    return List.of(words).subList(0, Math.min(3, words.length));
  }

  /** A copy of what a line holds, with every text in it changed. */
  @SuppressWarnings("unchecked")
  private static <T> T changed(T value, UnaryOperator<String> change) {
    if (value instanceof String text) return (T) change.apply(text);
    if (value instanceof List<?> list) {
      var copy = new ArrayList<Object>(list.size());
      for (Object each : list) copy.add(changed(each, change));
      return (T) copy;
    }
    if (value instanceof Map<?, ?> map) {
      var copy = new LinkedHashMap<Object, Object>();
      map.forEach((name, each) -> copy.put(name, changed(each, change)));
      return (T) copy;
    }
    return value;
  }

  /** How many operations each file was made from, as the summary of last time says it. The corpus does not hold them. */
  private static Map<String, Long> recordedBefore(Path summary) throws IOException {
    var recorded = new HashMap<String, Long>();
    if (!Files.exists(summary)) return recorded;
    Pattern line = Pattern.compile("(\\S+): (\\d+) of (\\d+) operations.*");
    for (String each : Files.readAllLines(summary)) {
      Matcher file = line.matcher(each);
      if (file.matches()) recorded.put(file.group(1), Long.parseLong(file.group(3)));
    }
    return recorded;
  }

  private List<String> summary(Map<String, Made> files) {
    var lines = new ArrayList<String>();
    lines.add("What the corpus holds, written by `Corpus` (docs/development/regression.md). Read the difference of this file;");
    lines.add("the compressed files beside it are its data. Below a file stands every kind of operation in which somebody other");
    lines.add("than the program decided something, with what the judgement says to it and how many kept operations are of it.");
    lines.add("");
    for (String group : GROUPS) {
      List<Made> all = files.entrySet().stream().filter(each -> each.getKey().startsWith(group)).map(Map.Entry::getValue).toList();
      var noticed = new BitSet();
      all.forEach(made -> noticed.or(made.noticed));
      lines.add(String.format("%s, %d files: %d of %d recorded operations kept, they notice %d of %d breakages of the judgement", group, all.size(),
          all.stream().mapToLong(made -> made.kept.size()).sum(), all.stream().mapToLong(made -> made.recorded).sum(), noticed.cardinality(), breakages.size()));
    }
    files.forEach((name, made) -> {
      lines.add("");
      lines.add(String.format("%s: %d of %d operations, %d kinds, notices %d breakages", name, made.kept.size(), made.recorded, made.kinds.size(), made.noticed.cardinality()));
      lines.add("  " + made.verdicts.toString().replaceAll("[{}]", "").replace("=", " "));
      made.decided.forEach((kind, count) -> lines.add("  " + count + " x " + kind + "\n      " + made.first.get(kind)));
    });
    return lines;
  }

  private static String cut(String text, int most) {
    String line = text.replaceAll("\\s+", " ").replaceAll("\\d{3,}", "N");
    return line.length() <= most ? line : line.substring(0, most) + "...";
  }
}

package io.ohmyrasp.agent.core;

import java.lang.management.ManagementFactory;
import java.lang.reflect.Field;
import java.util.AbstractList;
import java.util.AbstractMap;
import java.util.AbstractSet;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The switch that the mutation check puts into a copy of the judgement's source ({@link Breakages}). Every place that
 * can be broken has a number; the place whose number {@link #on} holds does the wrong thing, and all others do what the
 * source says. Each copy is compiled with this class once more, so each has a switch of its own.
 */
public final class Broken {
  /** The place that is broken, or -1. */
  public static int on = -1;
  /** The places that were asked since this was set, or null when nobody wants to know. */
  public static BitSet reached;
  /** How many places were asked. */
  public static long asked;
  /**
   * A broken loop does not end by itself, and may eat all memory: how many places may be asked, until when, how long this
   * thread may work, and what it may allocate. On a busy machine it waits a lot, and that does not count.
   */
  private static long limit = Long.MAX_VALUE;
  private static long until;
  private static long work;
  private static long most;
  /** The memory that this thread had allocated when the last thing began, and how long it had worked. */
  private static long bytesBefore;
  private static long workBefore;
  private static final com.sun.management.ThreadMXBean THREAD = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();

  /** A text that stands in for one that is gone. Nothing in a program or a request holds it. */
  private static final String GONE = "\uffff\uffff";

  /** The judgement did not come to an end. */
  public static final class TooLong extends Error {
    private static final long serialVersionUID = 1;
  }

  private Broken() {}

  /** Begins something short that asks about {@code usual} places when nothing is broken. */
  static void begin(long usual) {
    begin(new long[] {usual, 0, 0});
  }

  /** Begins something that takes {@code usual} when nothing is broken, in the words of {@link #taken}. What takes many times as much does not end. */
  static void begin(long[] usual) {
    begin();
    long time = 10 * usual[2] + 10_000_000_000L;
    limit = 20 * usual[0] + 100_000;
    most = bytesBefore + 2 * usual[1] + (1L << 29);
    work = workBefore + time;
    until = System.nanoTime() + time;
  }

  /** The same without any limit, for a judgement that is not broken. */
  static void begin() {
    asked = 0;
    limit = Long.MAX_VALUE;
    bytesBefore = THREAD.getCurrentThreadAllocatedBytes();
    workBefore = THREAD.getCurrentThreadCpuTime();
  }

  /** What was taken since then: how many places were asked, how much was allocated, and how many nanoseconds the thread worked. */
  static long[] taken() {
    return new long[] {asked, THREAD.getCurrentThreadAllocatedBytes() - bytesBefore, THREAD.getCurrentThreadCpuTime() - workBefore};
  }

  private static void ask() {
    if (++asked > limit) throw new TooLong();
    if ((asked & 63) != 0 || limit == Long.MAX_VALUE) return;
    // To ask how long the thread worked takes longer than to look at the clock.
    if (System.nanoTime() > until && THREAD.getCurrentThreadCpuTime() > work || THREAD.getCurrentThreadAllocatedBytes() > most) throw new TooLong();
  }

  private static boolean at(int place) {
    ask();
    if (reached != null) reached.set(place);
    return place == on;
  }

  /** Whether one of {@code count} places from {@code first} on is broken: which one, or -1. */
  private static int among(int first, int count) {
    ask();
    if (reached != null) reached.set(first, first + count);
    return on >= first && on < first + count ? on - first : -1;
  }

  /** A field is read that the places from {@code first} up to {@code end} gave its value when the class was loaded. */
  static <T> T read(int first, int end, T value) {
    if (reached != null) reached.set(first, end);
    return value;
  }

  static boolean read(int first, int end, boolean value) {
    if (reached != null) reached.set(first, end);
    return value;
  }

  static int read(int first, int end, int value) {
    if (reached != null) reached.set(first, end);
    return value;
  }

  static char read(int first, int end, char value) {
    if (reached != null) reached.set(first, end);
    return value;
  }

  static boolean is(int place, boolean value) {
    return at(place) != value;
  }

  /** A comparison that takes the edge for the other side when it is broken. */
  static boolean order(int place, long left, char order, long right) {
    // Only where both sides are equal does the edge say anything else.
    boolean moved = left == right && at(place);
    return switch (order) {
      case '<' -> moved ? left <= right : left < right;
      case 'l' -> moved ? left < right : left <= right;
      case '>' -> moved ? left >= right : left > right;
      default -> moved ? left > right : left >= right;
    };
  }

  /** The constant that follows {@code value} in its enumeration. While that is being loaded, only its first ones are there. */
  static <E extends Enum<E>> E other(int place, E value) {
    if (!at(place)) return value;
    var there = new ArrayList<E>();
    for (Field each : value.getDeclaringClass().getFields()) {
      try {
        if (each.isEnumConstant() && each.get(null) != null) there.add(value.getDeclaringClass().cast(each.get(null)));
      } catch (IllegalAccessException impossible) {
        throw new IllegalStateException(impossible);
      }
    }
    return there.get((there.indexOf(value) + 1) % there.size());
  }

  static <E extends Enum<E>> E some(int place, Class<E> type, E nothing) {
    return at(place) ? type.getEnumConstants()[0] : nothing;
  }

  static <T> T nothing(int place, T value) {
    return value != null && at(place) ? null : value;
  }

  static int number(int place, int value) {
    return at(place) ? value == 0 ? 1 : 0 : value;
  }

  static long number(int place, long value) {
    return at(place) ? value == 0 ? 1 : 0 : value;
  }

  static String gone(int place, String text) {
    return at(place) ? GONE : text;
  }

  /** A text that the code searches for single characters, without one of them. */
  static String without(int first, String text) {
    int lost = among(first, text.length());
    return lost < 0 ? text : text.substring(0, lost) + text.substring(lost + 1);
  }

  static String pick(int first, String text, String... others) {
    int other = among(first, others.length);
    return other < 0 ? text : others[other];
  }

  /** A list that has lost one entry when it is asked. */
  static <T> List<T> list(int first, List<T> entries) {
    return new AbstractList<T>() {
      @Override
      public T get(int index) {
        return at(first + index) ? lost(entries.get(index)) : entries.get(index);
      }

      @Override
      public int size() {
        return entries.size();
      }
    };
  }

  /** A set in the order of its source: the JDK's own sets have a new order in every process. */
  static <T> Set<T> set(int first, List<T> entries) {
    List<T> list = list(first, entries);
    return new AbstractSet<T>() {
      @Override
      public Iterator<T> iterator() {
        return list.iterator();
      }

      @Override
      public int size() {
        return list.size();
      }
    };
  }

  @SuppressWarnings("unchecked")
  private static <T> T lost(T entry) {
    return (T) (entry instanceof List ? List.of(GONE) : GONE);
  }

  /**
   * A table of programs and their options that has lost a program or an option. The places are numbered as the words
   * stand in {@code lines}, where the names of programs with the same options are one word with commas in it.
   */
  static Map<String, List<String>> table(int first, String lines, Map<String, List<String>> table) {
    Map<String, Integer> programs = new HashMap<>();
    Map<String, Integer> options = new HashMap<>();
    int place = first;
    for (String line : lines.split("\n")) {
      String[] words = line.split(" ");
      String[] names = words[0].split(",");
      for (int i = 0; i < names.length; i++) {
        programs.put(names[i], place + i);
        options.put(names[i], place + names.length);
      }
      place += names.length + words.length - 1;
    }
    return new AbstractMap<String, List<String>>() {
      @Override
      public List<String> get(Object program) {
        List<String> known = table.get(program);
        if (known == null || at(programs.get(program))) return null;
        int lost = among(options.get(program), known.size());
        if (lost < 0) return known;
        List<String> rest = new ArrayList<>(known);
        rest.set(lost, GONE);
        return rest;
      }

      @Override
      public boolean containsKey(Object program) {
        return get(program) != null;
      }

      @Override
      public Set<Map.Entry<String, List<String>>> entrySet() {
        return table.entrySet();
      }
    };
  }
}

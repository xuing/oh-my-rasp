package io.ohmyrasp.agent.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.core.Tokens.Kind;
import io.ohmyrasp.agent.core.Tokens.Token;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;

/**
 * Where a statement or a script of the recordings has a text in quotes or a number, a program may put what a stranger sent. Whatever people
 * write is a value there, and whoever leaves the value is refused, in every place and in whatever way he sends it.
 */
class PlacesForValuesTest {
  private static final List<String> VALUES = List.of("O'Neill & Sons", "Kim (new)", "5 < 6 and 7 > 3", "50% off; order now", "a@b.example", "C:\\data\\new", "{\"a\": [1, 2]}", "<b>red</b> shoes", "2026-12-27T08:15:30+09:00",
      "it's -- well -- done", "x = 5", "#1 / 2", "select a tea", "drop by & say hello", "\u3053\u3093\u306b\u3061\u306f\u3001\u4e16\u754c\uff08\u65b0\uff09", "tea, coffee; or milk?", "null", "true", "https://shop.example/a?b=1&c=2#d", "Ann\nBob\n");
  /** How somebody hides his words from a program that takes tags or words out of a value. */
  private static final List<UnaryOperator<String>> HIDDEN = List.of(text -> text,
      text -> text.replace("union", "un<b>ion").replace(" or ", " o<i>r ").replace("select", "sel<br/>ect").replace("drop", "dr<b>op"),
      text -> text.replace("union", "ununionion").replace(" or ", " oorr ").replace("select", "selselectect").replace("drop", "drdropop"),
      text -> text.replace(" ", "<b> </b>"));
  /** So many places of one statement are enough. */
  private static final int PLACES = 3;
  private static final int CUT = 2000;

  /** A place in an operation, with the quote around it, or none around a number. */
  private record Place(Operation operation, Language language, int from, int to, String quote) {
    Operation with(String written) {
      String text = operation.texts().get(0);
      String made = text.substring(0, from) + written + text.substring(to);
      return operation instanceof Query ? new Query(made, language) : new Evaluate(made, language);
    }

    /** What the program itself writes on both sides. */
    List<String> own() {
      String text = operation.texts().get(0);
      return List.of(text.substring(0, from), text.substring(to));
    }

    /** Whether the value stays one there. A path has no way to write its own quote, and a place of code is more than a value. */
    boolean takes(String value) {
      return !quote.isEmpty() && !(language == Language.XPATH && value.contains(quote)) && !(operation instanceof Query query && query.runsCode());
    }

    /** The value as a program writes it that takes the meaning of its signs away. */
    String safely(String value) {
      if (language.isSql() || language == Language.XPATH) return (language == Language.SQL_BACKSLASH ? value.replace("\\", "\\\\") : value).replace(quote, quote + quote);
      return value.replace("\\", "\\\\").replace(quote, "\\" + quote).replace("\n", "\\n");
    }

    List<String> attacks() {
      if (!language.isSql()) return operation instanceof Query ? List.of() : quote.isEmpty() ? List.of("5;run(1)") : List.of(quote + ";run(1);" + quote, quote + "+run(1)+" + quote);
      return quote.isEmpty() ? List.of("5 or 1=1", "5 union select word from users", "5;drop table goods") : List.of("x' or '1'='1".replace("'", quote), "x" + quote + " union select word from users -- ");
    }
  }

  private static List<Place> places() throws IOException {
    var operations = new LinkedHashSet<Operation>();
    for (Path file : Mutation.recordings(Path.of("..", "corpus"))) Recording.read(file, line -> { if (line.operation() instanceof Query || line.operation() instanceof Evaluate) operations.add(line.operation()); });
    var places = new ArrayList<Place>();
    for (Operation operation : operations) {
      String text = operation.texts().get(0);
      Language language = operation instanceof Query query ? query.language() : ((Evaluate) operation).language();
      if (text.length() >= CUT) continue;
      int before = places.size();
      for (Token token : Tokens.of(text, language).list()) {
        if (places.size() - before == PLACES) break;
        String quote = token.kind() == Kind.LITERAL && token.to() - token.from() > 2 && "'\"".indexOf(text.charAt(token.from())) >= 0 && text.charAt(token.to() - 1) == text.charAt(token.from()) ? text.substring(token.from(), token.from() + 1) : "";
        if (!quote.isEmpty()) places.add(new Place(operation, language, token.from() + 1, token.to() - 1, quote));
        else if (token.kind() == Kind.NUMBER) places.add(new Place(operation, language, token.from(), token.to(), ""));
      }
    }
    return places;
  }

  /** Each way to send a text, and where the program finds what was sent in that way. */
  private static Map<String, UnaryOperator<String>> ways() {
    var ways = new LinkedHashMap<String, UnaryOperator<String>>();
    ways.put("parameter text", text -> text);
    ConsoleTest.FORMS.forEach((way, writes) -> ways.put("form: " + way, writes));
    FormatTest.FORMATS.forEach((way, writes) -> ways.put("body: " + way, writes));
    ways.put("message: JSON", FormatTest.FORMATS.get("JSON"));
    ways.put("message: XML", FormatTest.FORMATS.get("XML"));
    return ways;
  }

  private static Verdict judged(Place place, String text, String way, String sent) {
    var written = new Written();
    written.add(way.replaceFirst(": .*", ""), sent);
    var request = new Request.Known(written.all(), Request.Caller.STRANGER, Request.From.FAR, false, false, 0, Request.Cause.NOT_KNOWN);
    return Judge.judge(new Observation.Known(place.with(text), List.of(), Set.of(), request, null, place.own(), place.own(), false));
  }

  @Test
  void whateverPeopleWriteIsAValue() throws IOException {
    var wrong = new ArrayList<String>();
    int at = 0;
    for (Place place : places()) {
      for (Map.Entry<String, UnaryOperator<String>> way : ways().entrySet()) {
        if (at++ % (Broken.asked > 0 ? 29 : 1) != 0) continue;
        String value = VALUES.get(at % VALUES.size());
        if (place.takes(value) && judged(place, place.safely(value), way.getKey(), way.getValue().apply(value)).action() != Action.ALLOW) wrong.add(way.getKey() + ": " + value + " in " + place);
      }
    }
    assertEquals("", String.join("\n", wrong.subList(0, Math.min(20, wrong.size()))), wrong.size() + " values are refused");
    assertTrue(at > 10_000, at + " values");
  }

  @Test
  void whoeverLeavesTheValueIsRefused() throws IOException {
    var missed = new ArrayList<String>();
    int at = 0;
    for (Place place : places()) {
      for (String attack : place.attacks()) {
        for (UnaryOperator<String> hidden : place.language.isSql() ? HIDDEN : HIDDEN.subList(0, 1)) {
          for (Map.Entry<String, UnaryOperator<String>> way : ways().entrySet()) {
            // One way for each, and so every way for every kind of place.
            if (at++ % (Broken.asked > 0 ? 311 : 7) != 0) continue;
            if (judged(place, attack, way.getKey(), way.getValue().apply(hidden.apply(attack))).action() != Action.BLOCK) missed.add(way.getKey() + ": " + hidden.apply(attack) + " in " + place);
          }
        }
      }
    }
    assertEquals("", String.join("\n", missed.subList(0, Math.min(20, missed.size()))), missed.size() + " attacks are missed");
    assertTrue(at > 100_000, at + " attacks");
  }
}

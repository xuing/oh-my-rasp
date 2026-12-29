package io.ohmyrasp.agent.core;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Random;
import java.util.regex.MatchResult;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

final class SkimTest {
  private static final List<String> NAMES = List.of("select", "merge", "insert", "stock.internal", "ab");
  private static final List<String> PIECES = List.of(" ", "\"", "'", "''", "\\", "\\n", "\\u0073", "%", "%73", "%2573", "&", "&#115;", "&from=", "<", "<![CDATA[", "=", "==", "+", "-", "/", "_", ".", ",", ";",
      "{", "}", "\n", "\u0001", "ü", "É", "ª", "²", "\u017F", "\u212A", "\uFF53", "日本", "。", "，", "、", "한", "Ω", "\uD835\uDC00", "\uD800", "0", "7", "SELECT", "sel", "ect", "please don't", "https://example.org/wish?list=");
  private static final Pattern NAME = Pattern.compile("[a-z0-9]+(?:[._-]+[a-z0-9]+)*");

  private static final Pattern IN_NAME = Pattern.compile("[a-z0-9._-]+");

  private static boolean mayHave(String text, String name) {
    return new Skim(text, new Budget(8L * text.length())).mayHave(name);
  }

  /** A few letters become ours in the other case, and many signs do in another form. */
  @Test
  void everyCharacterIsSeenAsWhatItMayStandFor() {
    for (int c = 1; c < 0x10000; c++) {
      String one = String.valueOf((char) c);
      for (String form : List.of(one, Glance.compatible(one))) {
        String said = Index.fold(form);
        if (IN_NAME.matcher(said).matches()) assertTrue(mayHave("a mer" + one + "ge b", "mer" + said + "ge"), Integer.toHexString(c));
      }
    }
  }

  /** The signs of East Asia have other forms, and still say nothing. */
  @Test
  void whatIsWrittenInAnyLanguageNeedsNoSecondLook() {
    for (String text : List.of("这是送给朋友的礼物，请不要写价格。", "「贈り物」です、よろしくお願いします。", "선물입니다. 가격은 쓰지 마세요", "Это подарок, не пишите цену", "Ein Geschenk für Zoë – bitte ohne Preis…", "🎁 ½ kg")) {
      assertFalse(mayHave(text, "merge"), text);
      assertTrue(mayHave(text + "ｍerge", "merge"), text);
    }
  }

  /** What people write costs no more than to go through it once. Whoever has less time than that says that the name may be there. */
  @Test
  void ordinaryTextIsLookedAtOnce() {
    for (String text : List.of("red, blue; 7 (x)", "ÀÿÉ, ß", "礼物，价格。「贈り物」です、お願い：？！（한）", "Это, подарок", "\u3042\u30A2\u3400\uAC00")) {
      assertFalse(new Skim(text, new Budget(text.length())).mayHave("merge"), text);
      assertTrue(new Skim(text, new Budget(text.length() - 1)).mayHave("merge"), text);
    }
    // To make another form costs as much, and then somebody has to go through that.
    for (String text : List.of("ａ, x", "%41, x")) {
      assertTrue(new Skim(text, new Budget(2 * text.length() - 1)).mayHave("merge"), text);
      assertFalse(new Skim(text, new Budget(3 * text.length())).mayHave("merge"), text);
    }
  }

  /** A name stands there in one case and without quotes, whatever is around it. */
  @Test
  void quotesAndCasesDoNotHideAName() {
    for (String text : List.of("merge", "a MERGE b", "\"mer'g\"e", "日mErge本", "'merge")) assertTrue(mayHave(text, "merge"), text);
    for (String text : List.of("", "mer ge", "merg", "erge", "mer\nge")) assertFalse(mayHave(text, "merge"), text);
  }

  /** Behind a word and a blank stands another word, and behind a sign a value that may be packed. */
  @Test
  void aWordBehindAnotherOneIsNotUnpacked() {
    assertFalse(mayHave("the bWVyZ2U=", "merge"));
    for (String text : List.of("bWVyZ2U=", "=bWVyZ2U=", ": bWVyZ2U=", "the =\n bWVyZ2U=")) assertTrue(mayHave(text, "merge"), text);
  }

  /** Whatever is found by taking a text apart may be there at a quick look as well. */
  @Test
  void nothingIsDeniedThatIsThere() {
    var random = new Random(7);
    int found = 0;
    for (int i = 0; i < 20_000; i++) {
      var text = new StringBuilder();
      for (int pieces = 1 + random.nextInt(12); pieces > 0; pieces--) text.append(piece(random));
      var written = new Written();
      written.add("parameter url", text.toString());
      var skim = new Skim(text.toString(), new Budget(8L * text.length()));
      List<String> words = written.all().inputs().stream().flatMap(input -> NAME.matcher(input.text()).results()).map(MatchResult::group).filter(NAMES::contains).toList();
      for (String word : words) assertTrue(skim.mayHave(word), word + " in " + text);
      found += words.size();
    }
    assertTrue(found > 10_000, () -> "too few names to tell anything");
  }

  private static String piece(Random random) {
    String name = NAMES.get(random.nextInt(NAMES.size()));
    String piece = PIECES.get(random.nextInt(PIECES.size()));
    int cut = 1 + random.nextInt(name.length() - 1);
    return switch (random.nextInt(12)) {
      case 0 -> name;
      case 1 -> Base64.getEncoder().encodeToString((piece + name + piece).getBytes(StandardCharsets.UTF_8));
      case 2 -> URLEncoder.encode(piece + name, StandardCharsets.UTF_8);
      case 3 -> name.substring(0, cut) + (char) (name.charAt(cut) + 0xFEE0) + name.substring(cut + 1);
      case 4 -> "％" + Integer.toHexString(name.charAt(0)) + name.substring(1);
      case 5 -> name.substring(0, cut) + "'" + name.substring(cut);
      default -> piece;
    };
  }
}

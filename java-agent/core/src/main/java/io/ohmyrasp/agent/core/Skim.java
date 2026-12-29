package io.ohmyrasp.agent.core;

import java.util.ArrayList;
import java.util.List;

/**
 * A text in every form that a quick look knows, to answer whether a name may be in it.
 *
 * <p>Java counts every branch and every call of a method until it has compiled it well, and that takes minutes when a busy server
 * has just started. All threads count in the same place, so with many processors a branch for each letter costs more than
 * all the rest of a request. So one loop without a branch or a call goes through the letters, and what it finds is few. What
 * looks for a name afterwards is the platform's own, which is compiled long before the first request.
 */
final class Skim {
  /** A letter or a digit in Base64. */
  private static final int LETTER = 1;
  /** Nothing that may stand between two of them. */
  private static final int END = 1 << 1;
  private static final int BLANK = 1 << 2;
  /** Not written down when a name is looked for, because nobody writes the quotes in it. */
  private static final int QUOTE = 1 << 3;
  private static final int PERCENT = 1 << 4;
  private static final int BACKSLASH = 1 << 5;
  private static final int AMPERSAND = 1 << 6;
  private static final int MARKUP = 1 << 7;
  /** May stand for a letter of ours, or for a sign that means something in one of the other ways to write a text. */
  private static final int COMPATIBLE = 1 << 8;
  /** Among these are the few that become a letter of ours in the other case. */
  private static final int CASED = 1 << 9;
  private static final String CASES = "\u0130i\u0131i\u017Fs\u212Ak";
  /** The signs that people in East Asia write all the time, each with ours. They end a word, and mean nothing else. */
  private static final String SIGNS = "\u3002.\u3001,\u300C(\u300D)\uFF0C,\uFF1A:\uFF1F?\uFF01!\uFF08(\uFF09)";
  private static final int BLOCK = 256;
  /** Where the characters of each block of 256 stand in the tables, and which bits of one say where. Most blocks have one place for all. */
  private static final int[] ROWS = new int[BLOCK];
  private static final int[] BITS = new int[BLOCK];
  private static final int[] KINDS = new int[4 * BLOCK];
  /** What is written down for each, or nothing where it is the character itself. */
  private static final char[] FOLDED = new char[4 * BLOCK];

  static {
    for (int block = 1; block != BLOCK; block++) {
      ROWS[block] = BLOCK + block;
      // Where the first one of a block is nothing but itself, so is every other one that matters here.
      KINDS[BLOCK + block] = END | (Glance.mayBeLetter((char) (block << 8)) ? COMPATIBLE : 0);
    }
    for (int i = 0; i < CASES.length(); i += 2) KINDS[ROWS[CASES.charAt(i) >> 8]] |= CASED;
    BITS[0] = BLOCK - 1;
    for (char c = 0; c != BLOCK; c++) {
      FOLDED[c] = Index.fold(c);
      KINDS[c] = (InBase64.isLetter(c) ? LETTER : InBase64.goesOn(c) ? 0 : END) | (c <= ' ' ? BLANK : 0) | (Glance.mayBeLetter(c) ? COMPATIBLE : 0);
    }
    KINDS['%'] |= PERCENT;
    KINDS['\\'] |= BACKSLASH;
    KINDS['&'] |= AMPERSAND;
    KINDS['<'] |= MARKUP;
    KINDS['"'] |= QUOTE;
    KINDS['\''] |= QUOTE;
    int row = 2 * BLOCK;
    for (char first : new char[] {'\u3000', '\uFF00'}) {
      for (int i = 0; i != BLOCK; i++) KINDS[row + i] = END | (Glance.mayBeLetter((char) (first + i)) ? COMPATIBLE : 0);
      ROWS[first >> 8] = row;
      BITS[first >> 8] = BLOCK - 1;
      row += BLOCK;
    }
    for (int i = 0; i < SIGNS.length(); i += 2) {
      char sign = SIGNS.charAt(i);
      int place = ROWS[sign >> 8] + (sign & BLOCK - 1);
      KINDS[place] = END;
      FOLDED[place] = SIGNS.charAt(i + 1);
    }
  }

  /** The text, and what is written in it in another way, each in one case and without quotes. */
  private final List<String> forms = new ArrayList<>(2);
  /** Whether nobody can tell from here what it says: a letter may be written in another way, or very many texts are packed in one. */
  private boolean isOpen;

  Skim(String text, Budget steps) {
    take(text, steps);
  }

  /** Whether {@code name}, which is in one case, may be in there. */
  boolean mayHave(String name) {
    if (isOpen) return true;
    for (String form : forms) if (form.contains(name)) return true;
    return false;
  }

  private void take(String text, Budget steps) {
    if (!steps.spend(text.length())) isOpen = true;
    if (isOpen) return;
    char[] letters = text.toCharArray();
    char[] form = new char[letters.length];
    int size = 0;
    // Where a text in Base64 may begin, and in the other sign where one has to end.
    int[] marks = new int[letters.length];
    int marked = 0;
    int kinds = 0;
    int isInWord = 0;
    for (int at = 0; at < letters.length; at++) {
      int c = letters[at];
      int place = ROWS[c >> 8] + (c & BITS[c >> 8]);
      int kind = KINDS[place];
      kinds |= kind;
      int folded = FOLDED[place];
      form[size] = (char) (folded | c & folded - 1 >> 31);
      size += 1 - (kind / QUOTE & 1);
      int isLetter = kind & LETTER;
      int isEnd = kind / END & 1;
      marks[marked] = at ^ -isEnd;
      marked += isLetter & ~isInWord | isEnd;
      // A blank changes nothing.
      isInWord = isLetter | isInWord & kind / BLANK;
    }
    isOpen = (kinds & AMPERSAND) != 0 && isWritten(text, '&')
        || (kinds & BACKSLASH) != 0 && isWritten(text, '\\') || (kinds & MARKUP) != 0 && text.contains("<![CDATA[");
    if (isOpen) return;
    String plain = new String(form, 0, size);
    for (int i = 0; (kinds & CASED) != 0 && i < CASES.length(); i += 2) plain = plain.replace(CASES.charAt(i), CASES.charAt(i + 1));
    forms.add(plain);
    unpack(text, marks, marked, steps);
    if ((kinds & COMPATIBLE) != 0) takeOther(text, Glance.compatible(text), steps);
    if ((kinds & PERCENT) != 0) takeOther(text, Decoded.percent(text), steps);
    if ((kinds & BACKSLASH) != 0) takeOther(text, Written.unquoted(text, 0, text.length(), '\uFFFF'), steps);
  }

  /** Takes the other form of the text. To make it costs as much as to go through it. */
  private void takeOther(String text, String other, Budget steps) {
    if (!steps.spend(text.length())) isOpen = true;
    else if (!other.equals(text)) take(other, steps);
  }

  /** Whether a letter or a sign may be written there by {@code sign}, as in {@code &#97;} but not in {@code \n}. */
  private static boolean isWritten(String text, char sign) {
    for (int at = text.indexOf(sign); at >= 0; at = text.indexOf(sign, at + 1)) if (Glance.isWritten(text, at)) return true;
    return false;
  }

  /** Takes the texts that are packed in this one, or gives up when that takes too long to tell. */
  private void unpack(String text, int[] marks, int marked, Budget steps) {
    int end = text.length();
    for (int i = marked - 1; i >= 0 && !isOpen; i--) {
      int at = marks[i];
      if (at < 0) end = ~at;
      if (at < 0 || InBase64.isTooShort(text, at, end)) continue;
      var packed = new InBase64(text, at, end);
      List<String> texts = packed.mayBeText() ? packed.texts() : List.of();
      if (!steps.spend(packed.size()) || texts == null) isOpen = true;
      else for (String plain : texts) take(plain, steps);
    }
  }
}

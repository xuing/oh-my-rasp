package io.ohmyrasp.agent.hook;

import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Finds the numbers of people in a text. Their check digits tell them from other numbers. */
final class PersonalData {
  private static final Pattern IDENTITY_CARD = Pattern.compile("(?<!\\d)[1-9]\\d{9}[01]\\d[0123]\\d\\d{3}[\\dxX](?!\\d)");
  private static final int[] WEIGHTS = {7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2};
  private static final Pattern MOBILE = Pattern.compile("(?<!\\w)(?:(?:00|\\+)?86 ?)?(1\\d{2})(?:[ -]?\\d){8}(?!\\w)");
  private static final Set<String> MOBILE_PREFIXES = Set.of(
      "130", "131", "132", "133", "134", "135", "136", "137", "138", "139", "145", "146", "147", "148", "149", "150",
      "151", "152", "153", "155", "156", "157", "158", "159", "165", "166", "170", "173", "174", "175", "176", "177",
      "178", "180", "181", "182", "183", "184", "185", "186", "187", "188", "189", "198", "199");
  private static final Pattern BANK_CARD = Pattern.compile("(?<!\\d)(?:62|3|5[1-5]|4\\d)\\d{2}(?:[ -]?\\d{4}){3}(?!\\d)");

  private PersonalData() {}

  /** What the text has first of them, or null. To try each pattern at each letter would take milliseconds for a long page. */
  static String kindIn(String text) {
    Matcher identityCard = IDENTITY_CARD.matcher(text).useTransparentBounds(true);
    Matcher mobile = MOBILE.matcher(text).useTransparentBounds(true);
    Matcher bankCard = BANK_CARD.matcher(text).useTransparentBounds(true);
    for (int at = 0; at < text.length(); at++) {
      if (!mayBegin(text, at)) continue;
      if (identityCard.region(at, text.length()).lookingAt() && isIdentityCard(identityCard.group())) return "Identity Card";
      if (mobile.region(at, text.length()).lookingAt() && MOBILE_PREFIXES.contains(mobile.group(1))) return "Mobile Number";
      if (bankCard.region(at, text.length()).lookingAt() && isBankCard(bankCard.group().replace(" ", "").replace("-", ""))) return "Bank Card";
    }
    return null;
  }

  /** Whether eleven digits begin there, with nothing but blanks and dashes between them. The shortest of these numbers has as many. */
  private static boolean mayBegin(String text, int at) {
    if (at > 0 && isDigit(text.charAt(at - 1))) return false;
    int digits = 0;
    for (int i = at; i < text.length() && digits < 11; i++) {
      char c = text.charAt(i);
      if (isDigit(c)) digits++;
      else if (i == at ? c != '+' : c != ' ' && c != '-') return false;
    }
    return digits == 11;
  }

  private static boolean isDigit(char c) {
    return c >= '0' && c <= '9';
  }

  private static boolean isIdentityCard(String number) {
    int sum = 0;
    for (int i = 0; i < WEIGHTS.length; i++) sum += Character.digit(number.charAt(i), 10) * WEIGHTS[i];
    char check = number.charAt(WEIGHTS.length);
    sum += check == 'X' || check == 'x' ? 10 : Character.digit(check, 10);
    return sum % 11 == 1;
  }

  private static boolean isBankCard(String number) {
    int sum = 0;
    for (int i = 0; i < number.length(); i++) {
      int digit = Character.digit(number.charAt(number.length() - 1 - i), 10);
      if (i % 2 == 1) digit *= 2;
      sum += digit / 10 + digit % 10;
    }
    return sum % 10 == 0;
  }
}

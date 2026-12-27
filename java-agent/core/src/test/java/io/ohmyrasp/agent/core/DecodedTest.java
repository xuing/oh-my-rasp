package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.evaluate;
import static io.ohmyrasp.agent.core.Seen.start;
import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.BitSet;
import java.util.List;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import org.junit.jupiter.api.Test;

/** A client writes a text in another form so that it passes through something else. What the program reads out of it has to be found. */
class DecodedTest {

  /** What was sent, in every form in which a program may take it up. */
  private static Index sent(String message) {
    var written = new Written();
    written.add("body", message);
    return written.all();
  }

  private static String base64(String text) {
    return Base64.getEncoder().encodeToString(text.getBytes(UTF_8));
  }

  // Bytes behind percent signs.

  @Test
  void aLetterIsFoundHoweverManyBytesItTakes() {
    // Two bytes, three and four, and the first letters of each length. The last one is a picture that only the phones of one maker show.
    for (String text : List.of("£5", "naïve café", "ࠀ 7", "ก ข", "中文", "𐀀", "📊 sales", "\uDBC0\uDC00 folder")) {
      assertTrue(sent(URLEncoder.encode(text, UTF_8).replace("+", "%20")).knows(text), text);
    }
  }

  /** Some programs take each byte for a letter. UTF-8 has none for these: they end too soon, are written too long, are half a letter or lie beyond the last one. */
  @Test
  void bytesThatAreNoLetterAreFoundOneByOne() {
    for (String bytes : List.of("%E9", "%80", "%C3%28", "%C0%AF", "%E0%80%AF", "%F0%80%80%AF", "%ED%A0%80", "%ED%BF%BF", "%F4%90%80%80", "%F5%80%80%80")) {
      String message = bytes + "%27 or 1=1";
      assertTrue(sent(message).knows(URLDecoder.decode(message, ISO_8859_1)), message);
    }
  }

  /** So an image or a key is known by its bytes. Of the signs that control something a text has only the blanks. */
  @Test
  void aByteIsStrangeWhenNoLetterOfAnyLanguageHasIt() {
    var known = new BitSet();
    for (int letter = '\t'; letter <= Character.MAX_CODE_POINT; letter += letter < 0x800 ? 1 : 61) {
      if (letter > '\r' && letter < ' ' || Character.getType(letter) == Character.SURROGATE) continue;
      for (byte each : Character.toString(letter).getBytes(UTF_8)) known.set(each & 0xFF);
    }
    for (int each = 0; each < 256; each++) assertEquals(!known.get(each), Decoded.isStrange((byte) each), Integer.toHexString(each));
  }

  @Test
  void aPercentSignThatBeginsNoByteStaysWhatItIs() {
    assertTrue(sent("5%gain%27 or 1=1").knows("5%gain' or 1=1"));
    assertTrue(sent("%27 or 1=100%").knows("' or 1=100%"));
  }

  /** Below Java a text ends at a zero. Bitbucket, CVE-2022-36804. */
  @Test
  void aZeroIsFound() {
    start("git", "archive", "--prefix=x\0--exec=id\0--remote=/", "HEAD").sends("query", "prefix=x%00--exec=id%00--remote=/").writes("git", "archive", "--prefix=", "HEAD")
        .isBlocked(Choice.COMMAND_GRAMMAR);
    assertTrue(sent("x%00--exec=id").knows("x\0--exec=id"));
    assertTrue(sent("{\"prefix\":\"x\\u0000--exec=id\"}").knows("x\0--exec=id"));
  }

  // Letters by their number or their name.

  @Test
  void aLetterThatJavaWritesByItsNumberIsFound() {
    assertTrue(sent("\\u0027 or 1=1").knows("' or 1=1"));
    assertTrue(sent("x\\uuu0027 or 1\\u003d1").knows("x' or 1=1"));
    assertTrue(sent("1\\u003D1 or a\\u0000b").knows("1=1 or a\0b"));
    // These four digits are a number.
    assertTrue(sent("\\u0027 or 2026=2026").knows("' or 2026=2026"));
    // An engine that undoes this is handed most of its texts without any.
    evaluate(Evaluate.unescaped("user.name == 'Kim'")).sends("form name", "Kim").isAllowed();
  }

  @Test
  void aLetterThatADocumentWritesByItsNumberIsFound() {
    for (String quote : List.of("&#39;", "&#x27;", "&#X27;", "&#0039;")) {
      assertTrue(sent(quote + " or 1=1").knows("' or 1=1"), quote);
      assertTrue(sent("<name>O" + quote + quote + " or 1=1</name>").knows("O'' or 1=1"), quote);
    }
    for (String tag : List.of("&#x3c;p&#x3E;", "&#60;p&#62;", "&lt;p&gt;", "&#x3Cp&#x3e")) assertTrue(sent(tag + " or 1=1").knows("<p> or 1=1"), tag);
    assertTrue(sent("; &lt;p&gt; or 1=1").knows("; <p> or 1=1"));
    // There is no letter with this number, and Q&A is no letter either.
    assertTrue(sent("&#x110000;&#39; or 1=1").knows("&#x110000;' or 1=1"));
    assertTrue(sent("Q&A; &#39; or 1=1").knows("Q&A; ' or 1=1"));
  }

  // Base64.

  /** A web shell gets its command like this. */
  @Test
  void theShortestCommandInBase64IsFound() {
    start("id").sends("form c", base64("id")).isBlocked(Choice.START_PROGRAM);
    // Without a sign at its end a short word is a word, and one byte is no text.
    for (String text : List.of("aWQ7", "Hw==", "eA==")) assertNull(Decoded.base64(text), text);
  }

  @Test
  void aTextOfShortLinesInBase64IsFound() {
    for (String text : List.of("id\nls\n", "a\tb\tc", "a\r\nb\r\n")) assertTrue(sent(base64(text)).knows(text), text);
  }

  /** Mail puts Base64 in lines, a header folds them, and an address has other letters for two of its signs. */
  @Test
  void aTextInBase64IsFoundHoweverItsLettersAreWritten() {
    String text = "id ??? >>> a.txt; id ??? >>> b.txt; id ??? >>> c.txt; id ??? >>> d.txt";
    String lines = Base64.getMimeEncoder().encodeToString(text.getBytes(UTF_8));
    for (String line : List.of("\r\n", "\n", " ", "\t")) assertTrue(sent(lines.replace("\r\n", line)).knows(text), lines.replace("\r\n", line));
    assertTrue(sent(base64(text).replace('+', '-')).knows(text));
    assertTrue(sent(base64(text).replace('/', '_')).knows(text));
  }

  @Test
  void aFewStrangeCharactersDoNotHideAText() {
    assertTrue(sent(base64("1 or 1=\0")).knows("1 or 1=\0"));
  }

  @Test
  void aBlankBehindANameAndItsPasswordHidesNothing() {
    var written = new Written();
    written.addHeader("authorization", "Basic " + base64("x' or 1=1 --:pass") + ' ');
    assertTrue(written.all().knows("x' or 1=1 --"));
  }

  @Test
  void whatIsNoTextIsNotTakenForOne() throws Exception {
    assertEquals("id; ls", Written.textIn("id; ls".getBytes(UTF_8)));
    for (int i = 0; i < 100; i++) assertNull(Written.textIn(MessageDigest.getInstance("SHA-256").digest(new byte[i])));
  }

  /** What is shorter is a number or the name of a session. */
  @Test
  void aPackedTextIsFoundFromSixtyFourBytesOn() throws Exception {
    String text = "<saml:Issuer>";
    int shortest = Integer.MAX_VALUE;
    for (int i = 0; i < 100; i++) {
      text += (char) ('!' + i * 37 % 90);
      var packed = new ByteArrayOutputStream();
      try (var out = new DeflaterOutputStream(packed, new Deflater(Deflater.BEST_COMPRESSION, true))) {
        out.write(text.getBytes(UTF_8));
      }
      if (packed.size() < 64) continue;
      shortest = Math.min(shortest, packed.size());
      assertTrue(sent(Base64.getEncoder().encodeToString(packed.toByteArray())).knows(text), text);
    }
    assertEquals(64, shortest);
  }

  /** A semicolon alone names no letter, and others may follow it. */
  @Test
  void aSignMayStandInFrontOfALetterInNumbers() {
    assertEquals(";s;", Decoded.entities(";&#115;;"));
    assertEquals("&amp", Decoded.entities("&amp"));
  }
}

package io.ohmyrasp.agent.observe;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The headers of HTTP/2 as a client packs them (HPACK, RFC 7541). A name or a value is a number when it was said before, so
 * both ends keep a table of what was said, and every block has to be read in its order. Letters that are frequent take
 * fewer bits than others.
 */
final class HeaderTable {
  /** What everybody knows without having said it, each a name, a blank and a value. */
  private static final String[] GIVEN = (":authority |:method GET|:method POST|:path /|:path /index.html|:scheme http|:scheme https|:status 200|:status 204|"
      + ":status 206|:status 304|:status 400|:status 404|:status 500|accept-charset |accept-encoding gzip, deflate|"
      + "accept-language |accept-ranges |accept |access-control-allow-origin |age |allow |authorization |cache-control |"
      + "content-disposition |content-encoding |content-language |content-length |content-location |content-range |"
      + "content-type |cookie |date |etag |expect |expires |from |host |if-match |if-modified-since |if-none-match |if-range |"
      + "if-unmodified-since |last-modified |link |location |max-forwards |proxy-authenticate |proxy-authorization |range |"
      + "referer |refresh |retry-after |server |set-cookie |strict-transport-security |transfer-encoding |user-agent |vary |"
      + "via |www-authenticate ").split("\\|");
  /**
   * How many bits each byte takes, A for five. That is all one has to know of the code: those with the same length follow
   * each other, and so do the lengths. The last one is the end of a text, which nobody sends.
   */
  private static final String LENGTHS = "ISXXXXXXXTZXXZXXXXXXXXZXXXXXXXXXBFFHIBDGFFDGDBBBAAABBBBBBBCDKBHFIBCCCCCCCCCCCCCCCCCCCCCCDCDIOIJBKABABABBBACCBBBABCBAAB"
      + "CCCCCKGJIXPRPPRRRSRSSSSSTSTTRSTSSSSQRSRSSTRQPRRSSQSRRTQRSSQQRQSRSSPRRRSRRSVVPORSRUVVVWWVTUOQVWWVWTQQVVXWWWPTPQRQQSRRUU"
      + "TTVSVWVVWWWWWXWWWWWVZ";
  private static final int SHORTEST = 5;
  private static final int LONGEST = 30;
  /** The bytes, those with the shortest code first. */
  private static final int[] LETTERS = new int[LENGTHS.length()];
  /** The first code of each length, and the place of its byte. */
  private static final int[] FIRST = new int[LONGEST + 2];
  private static final int[] PLACE = new int[LONGEST + 2];

  static {
    int place = 0;
    for (int length = SHORTEST; length <= LONGEST; length++) {
      PLACE[length] = place;
      for (int letter = 0; letter < LETTERS.length; letter++) if (LENGTHS.charAt(letter) - 'A' + SHORTEST == length) LETTERS[place++] = letter;
      FIRST[length + 1] = FIRST[length] + place - PLACE[length] << 1;
    }
    PLACE[LONGEST + 1] = place;
  }

  /**
   * The table is this large unless the client says otherwise. A server may let it use more, which we do not see. Of a larger
   * one than {@link #MOST} we know only what was said last.
   */
  private static final int USUAL = 4096;
  private static final int MOST = 1 << 16;

  /** What is done with a header. */
  interface Reader {
    void header(String name, String value);
  }

  /** What was said, the latest at the end. Those in front of {@link #first} are forgotten. */
  private final List<String[]> said = new ArrayList<>();
  private int first;
  private int size;
  private int limit = USUAL;

  private byte[] block;
  private int at;

  /** How much the table may hold. */
  int limit() {
    return limit;
  }

  /** Reads a block. @return whether all of it makes sense */
  boolean read(byte[] block, Reader reader) {
    this.block = block;
    at = 0;
    try {
      while (at < block.length) {
        int kind = block[at];
        if ((kind & 0x80) != 0) {
          String[] known = known(number(7));
          reader.header(known[0], known[1]);
        } else if ((kind & 0xE0) == 0x20) {
          limit = Math.min(number(5), MOST);
          forget(0);
        } else {
          boolean isKept = (kind & 0x40) != 0;
          int name = number(isKept ? 6 : 4);
          String[] header = {name == 0 ? text() : known(name)[0], text()};
          if (isKept) keep(header);
          reader.header(header[0], header[1]);
        }
      }
      return true;
    } catch (IndexOutOfBoundsException broken) {
      return false;
    } finally {
      this.block = null;
    }
  }

  private String[] known(int number) {
    if (number > GIVEN.length) {
      int place = said.size() - (number - GIVEN.length);
      if (place < first) throw new IndexOutOfBoundsException();
      return said.get(place);
    }
    String given = GIVEN[number - 1];
    int blank = given.indexOf(' ');
    return new String[] {given.substring(0, blank), given.substring(blank + 1)};
  }

  private void keep(String[] header) {
    int more = sizeOf(header);
    forget(more);
    if (more > limit) return;
    said.add(header);
    size += more;
  }

  /** Forgets the oldest ones until there is room for {@code more}. */
  private void forget(int more) {
    while (first < said.size() && size + more > limit) {
      size -= sizeOf(said.get(first));
      said.set(first++, null);
    }
    if (first <= said.size() / 2) return;
    said.subList(0, first).clear();
    first = 0;
  }

  private static int sizeOf(String[] header) {
    return header[0].length() + header[1].length() + 32;
  }

  /** A number in the last {@code bits} of a byte, and in the following ones when it is larger. */
  private int number(int bits) {
    int most = (1 << bits) - 1;
    long number = block[at++] & most;
    if (number < most) return (int) number;
    for (int shift = 0; ; shift += 7) {
      int next = block[at++];
      number += (long) (next & 0x7F) << shift;
      if (number > Integer.MAX_VALUE || shift > 28) throw new IndexOutOfBoundsException();
      if (next >= 0) return (int) number;
    }
  }

  private String text() {
    boolean isPacked = block[at] < 0;
    int length = number(7);
    if (length > block.length - at) throw new IndexOutOfBoundsException();
    int from = at;
    at += length;
    byte[] letters = isPacked ? unpacked(block, from, at) : Arrays.copyOfRange(block, from, at);
    // Nothing may end the line in which we write this down.
    for (int i = 0; i < letters.length; i++) if (letters[i] >= 0 && letters[i] < ' ') letters[i] = ' ';
    return new String(letters, StandardCharsets.ISO_8859_1);
  }

  private static byte[] unpacked(byte[] packed, int from, int to) {
    byte[] letters = new byte[(int) ((to - from) * 8L / SHORTEST)];
    int count = 0;
    int code = 0;
    int length = 0;
    for (int bit = 0; bit < (to - from) * 8L; bit++) {
      code = code << 1 | packed[from + (bit >> 3)] >> 7 - (bit & 7) & 1;
      if (++length < SHORTEST) continue;
      int place = PLACE[length] + code - FIRST[length];
      if (place < PLACE[length + 1]) {
        letters[count++] = (byte) LETTERS[place];
        code = 0;
        length = 0;
      } else if (length == LONGEST) throw new IndexOutOfBoundsException();
    }
    // What is left fills the last byte.
    return Arrays.copyOf(letters, count);
  }
}

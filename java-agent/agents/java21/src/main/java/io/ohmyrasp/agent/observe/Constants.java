package io.ohmyrasp.agent.observe;

import java.io.DataInputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * What a class file holds as text.
 *
 * @param strings the strings written in the code. Of a concatenation, the pieces between the values
 * @param types the classes that the code mentions, as the file writes them, such as {@code java/lang/Runtime}
 */
record Constants(List<String> strings, Set<String> types) {

  static Constants read(DataInputStream file) throws IOException {
    file.readLong(); // the mark of a class file and its version
    int count = file.readUnsignedShort();
    var text = new String[count];
    var strings = new ArrayList<Integer>();
    var types = new ArrayList<Integer>();
    for (int i = 1; i < count; i++) {
      int tag = file.readUnsignedByte();
      switch (tag) {
        case 1 -> text[i] = file.readUTF();
        case 7 -> types.add(file.readUnsignedShort());
        case 8 -> strings.add(file.readUnsignedShort());
        case 16, 19, 20 -> file.readUnsignedShort(); // a method's type, a module, a package
        case 15 -> { // a method handle
          file.readUnsignedByte();
          file.readUnsignedShort();
        }
        case 3, 4, 9, 10, 11, 12, 17, 18 -> file.readInt(); // a number, or two references to other entries
        case 5, 6 -> { // a long number takes two places
          file.readLong();
          i++;
        }
        default -> throw new IOException("a class file with an entry of unknown kind " + tag);
      }
    }
    var named = new HashSet<String>();
    for (int at : types) named.add(text[at]);
    var pieces = new ArrayList<String>();
    for (int at : strings) addPieces(text[at], pieces);
    return new Constants(pieces, named);
  }

  /** The compiler marks the place of a value in a concatenation with one of two characters. */
  private static void addPieces(String text, List<String> pieces) {
    int from = 0;
    for (int at = 0; at <= text.length(); at++) {
      if (at < text.length() && text.charAt(at) != '\1' && text.charAt(at) != '\2') continue;
      if (at - from > 1) pieces.add(text.substring(from, at));
      from = at + 1;
    }
  }
}

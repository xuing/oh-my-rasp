package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.asm.OhMyRaspTransformer;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.Handle;
import org.objectweb.asm.MethodVisitor;

/**
 * What a class file holds as text.
 *
 * @param strings the strings written in the code. Of a concatenation or a format also the pieces between the values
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

  /** The strings in the code of each method. Methods with the same name count as one. */
  static Map<String, List<String>> byMethod(InputStream file) throws IOException {
    var strings = new HashMap<String, List<String>>();
    new ClassReader(file).accept(new ClassVisitor(OhMyRaspTransformer.api()) {
      @Override
      public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
        var pieces = strings.computeIfAbsent(name, each -> new ArrayList<>());
        return new MethodVisitor(OhMyRaspTransformer.api()) {
          @Override
          public void visitLdcInsn(Object value) {
            if (value instanceof String text) addPieces(text, pieces);
          }

          @Override
          public void visitInvokeDynamicInsn(String called, String type, Handle bootstrap, Object... arguments) {
            for (Object argument : arguments) if (argument instanceof String text) addPieces(text, pieces);
          }
        };
      }
    }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
    return strings;
  }

  /**
   * Where a value goes. The compiler marks the place in a concatenation with one of two characters. Formats have places
   * such as {@code %1$s} and {@code {0}}.
   */
  private static final Pattern VALUE = Pattern.compile("[\\x01\\x02]|%(?:\\d+\\$)?[-#+ 0,(<]*\\d*(?:\\.\\d+)?[a-zA-Z]|\\{\\d*\\}");

  private static void addPieces(String text, List<String> pieces) {
    boolean joined = text.indexOf('\1') >= 0 || text.indexOf('\2') >= 0;
    // What looks like a format may mean what it says.
    if (!joined && text.length() > 1) pieces.add(text);
    if (!joined && text.indexOf('%') < 0 && text.indexOf('{') < 0) return;
    int from = 0;
    for (Matcher value = VALUE.matcher(text); value.find(); from = value.end()) if (value.start() - from > 1) pieces.add(text.substring(from, value.start()));
    if (from > 0 && text.length() - from > 1) pieces.add(text.substring(from));
  }
}

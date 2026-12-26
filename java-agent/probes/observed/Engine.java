import java.io.File;
import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

/** Something that is given a text and works on it. It reads the note on a shelf, and with that the file it is in. */
abstract class Engine extends Use {
  static final String SAYS = "green tea";

  final Shelf shelf() throws IOException {
    return new Shelf(file("note.txt", SAYS));
  }

  final Map<String, Object> model() throws IOException {
    Map<String, Object> model = new HashMap<>();
    model.put("shelf", shelf());
    return model;
  }

  static void evaluates(String language, String text) {
    seen("Evaluate", language, text, null, null);
  }

  final void reads(String by, String text) {
    seen("UseFile", "READ", new File(here, "note.txt").getPath(), by, text);
  }

  final void expression(String text) {
    evaluates("EXPRESSION", text);
    reads("EXPRESSION", text);
  }

  /** An interpreter that is on the stack already when it is given the text. */
  static void evaluatesItself(String text) {
    seen("Evaluate", "SCRIPT", text, "SCRIPT", null);
  }

  final void script(String text) {
    evaluates("SCRIPT", text);
    reads("SCRIPT", text);
  }

  final void template(String text) {
    evaluates("TEMPLATE", text);
    reads("EXPRESSION", text);
  }
}

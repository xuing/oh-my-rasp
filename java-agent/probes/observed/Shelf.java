import java.io.File;
import java.io.IOException;

/** Something that a page shows. */
public class Shelf {
  private final File note;

  Shelf(File note) {
    this.note = note;
  }

  public String getNote() throws IOException {
    return Use.text(note);
  }
}

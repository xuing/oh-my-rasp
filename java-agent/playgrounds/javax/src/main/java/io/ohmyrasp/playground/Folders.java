package io.ohmyrasp.playground;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import javax.servlet.http.Part;

/** Files that a request names. Nothing checks whether they lie in the folder that they belong to. */
final class Folders {
  private final File reports;
  private final File notes;

  Folders(File reports, File notes) {
    this.reports = reports;
    this.notes = notes;
  }

  String read(String name) throws IOException {
    try (InputStream file = new FileInputStream(new File(reports, name))) {
      return Text.of(file);
    }
  }

  String list(String folder) {
    return Arrays.toString(new File(reports, folder).list());
  }

  /** The notes lie among the pages of this application, so a page that is saved as a note runs. */
  String save(String name, String text) throws IOException {
    try (OutputStream file = new FileOutputStream(new File(notes, name))) {
      file.write(text.getBytes(StandardCharsets.UTF_8));
    }
    return "saved " + name;
  }

  String save(Part upload) throws IOException {
    try (InputStream content = upload.getInputStream()) {
      return save(upload.getSubmittedFileName(), Text.of(content));
    }
  }
}

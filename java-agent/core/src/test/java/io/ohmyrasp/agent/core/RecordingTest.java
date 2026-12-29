package io.ohmyrasp.agent.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.zip.GZIPOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RecordingTest {
  @Test
  void onlyLiveCaptureCanKeepAPartialFile(@TempDir Path folder) throws IOException {
    Path file = folder.resolve("observations.jsonl");
    Files.writeString(file, "{}\n{");
    var seen = new ArrayList<Recording.Line>();
    Recording.read(file, seen::add);
    assertEquals(1, seen.size());
    assertThrows(IOException.class, () -> Recording.read(file, line -> {}, true));
  }

  @Test
  void aCompleteLastLineDoesNotExcuseAMissingGzipTrailer(@TempDir Path folder) throws IOException {
    Path file = folder.resolve("observations.jsonl.gz");
    var bytes = new ByteArrayOutputStream();
    try (var gzip = new GZIPOutputStream(bytes)) {
      gzip.write(new byte[] {'{', '}', '\n'});
    }
    var seen = new ArrayList<Recording.Line>();
    Files.write(file, bytes.toByteArray());
    Recording.read(file, seen::add, true);
    assertEquals(1, seen.size());
    Files.write(file, Arrays.copyOf(bytes.toByteArray(), bytes.size() - 4));
    assertThrows(IOException.class, () -> Recording.read(file, line -> {}, true));
    Recording.read(file, line -> {});
  }
}

package io.ohmyrasp.agent.observe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;

/** What the texts say that came in an archive. */
class UnpackingTest {
  private static byte[] archive(byte[]... members) throws IOException {
    var bytes = new ByteArrayOutputStream();
    try (var out = new ZipOutputStream(bytes)) {
      for (int i = 0; i < members.length; i++) {
        out.putNextEntry(new ZipEntry("member" + i));
        out.write(members[i]);
        out.closeEntry();
      }
    }
    return bytes.toByteArray();
  }

  private static byte[] bytes(String text) {
    return text.getBytes(StandardCharsets.UTF_8);
  }

  private static byte[] joined(byte[]... pieces) {
    var all = new ByteArrayOutputStream();
    for (byte[] piece : pieces) all.writeBytes(piece);
    return all.toByteArray();
  }

  @Test
  void anArchiveMayHoldOthers() throws IOException {
    byte[] picture = {1, 2, 0, 0, 3};
    byte[] third = archive(bytes("a plum"), archive(bytes("a pear")));
    assertEquals(List.of("a fig", "a plum"), Unpacking.texts(archive(picture, bytes("a fig"), archive(third))));
    assertEquals(List.of(), Unpacking.texts(bytes("PK and nothing more")));
  }

  @Test
  void aFormMayHoldSeveral() throws IOException {
    byte[] begin = bytes("--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"goods.zip\"\r\n\r\n");
    assertEquals(List.of("a plum", "a pear"), Unpacking.texts(joined(begin, archive(bytes("a plum")), bytes("\r\n"), begin, archive(bytes("a pear")), bytes("\r\n--b--"))));
  }

  /** A few kilobytes can hold gigabytes of zeros. */
  @Test
  void aSmallArchiveIsNotUnpackedForEver() throws IOException {
    byte[] large = archive(new byte[1 << 26], bytes("a plum"));
    assertEquals(List.of(), Unpacking.texts(large));
  }

  /** With an empty line for a name, each empty file in an archive looks like the beginning of another one that goes on to the end. */
  @Test
  void nobodyKeepsTheProgramBusyWithArchivesInArchives() {
    byte[] empty = new byte[32];
    System.arraycopy(new byte[] {'P', 'K', 3, 4, 20}, 0, empty, 0, 5);
    empty[26] = 2;
    empty[30] = empty[31] = '\n';
    var body = new ByteArrayOutputStream();
    while (body.size() < 1 << 20) body.writeBytes(empty);
    assertEquals(List.of(), assertTimeoutPreemptively(Duration.ofSeconds(5), () -> Unpacking.texts(body.toByteArray())));
  }
}

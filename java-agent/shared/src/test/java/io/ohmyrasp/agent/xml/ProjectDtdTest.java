package io.ohmyrasp.agent.xml;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.Arrays;
import java.util.Collections;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ProjectDtdTest {
  @Test void onlyPlainRelativeIdentifiers() {
    assertTrue(ProjectDtd.safeRelative("src/main/resources/schemas/1.2/report.dtd"));
    for (String name : new String[] {"", "../a.dtd", "/absolute.dtd", "src//a.dtd", "src/./a.dtd", "src/../a.dtd",
        "dir/%20.dtd", "dir/a.dtd#part", "dir/a.dtd?view", "dir\\a.dtd", "file:dir/a.dtd"}) {
      assertFalse(ProjectDtd.safeRelative(name));
    }
  }

  @Test void freshAndCoarseTimestampsRequireAnotherComparison() {
    FileTime change = FileTime.from(1_000_001, TimeUnit.NANOSECONDS);
    assertFalse(ProjectDtd.cacheable(Collections.<String, Object>emptyMap(), 8000));
    assertFalse(ProjectDtd.cacheable(Collections.<String, Object>singletonMap("ctime", change), 1999));
    assertFalse(ProjectDtd.cacheable(Collections.<String, Object>singletonMap("ctime", FileTime.fromMillis(1)), 8000));
    assertTrue(ProjectDtd.cacheable(Collections.<String, Object>singletonMap("ctime", change), 8000));
  }

  @Test void sameSizeAndMtimeDoNotProveIdentity(@TempDir Path temp) throws Exception {
    Path root = temp.toRealPath();
    Path source = root.resolve("source.dtd");
    Path deployed = root.resolve("deployed.dtd");
    byte[] content = new byte[10438];
    Arrays.fill(content, (byte) 'a');
    FileTime time = FileTime.fromMillis(1700000000000L);
    Files.setLastModifiedTime(Files.write(source, content), time);
    Files.setLastModifiedTime(Files.write(deployed, content), time);
    assertTrue(ProjectDtd.sameContents(source, deployed));
    assertTrue(ProjectDtd.sameContents(source, deployed));
    content[content.length - 1] = 'b';
    Files.setLastModifiedTime(Files.write(source, content), time);
    assertFalse(ProjectDtd.sameContents(source, deployed));
    Files.setLastModifiedTime(Files.write(deployed, content), time);
    assertTrue(ProjectDtd.sameContents(source, deployed));
    Files.delete(deployed);
    content[0] = 'c';
    Files.setLastModifiedTime(Files.write(deployed, content), time);
    assertFalse(ProjectDtd.sameContents(source, deployed));
  }

  @Test void rejectsIndirectAndOversizeFiles(@TempDir Path temp) throws IOException {
    Path root = temp.toRealPath();
    Path first = root.resolve("source.dtd");
    Path other = root.resolve("copy.dtd");
    for (int size : new int[] {0, 65537}) {
      Files.write(first, new byte[size]);
      Files.write(other, new byte[size]);
      assertFalse(ProjectDtd.sameContents(first, other));
    }
    Files.write(first, new byte[] {42});
    Files.write(other, new byte[] {42});
    Path alias = Files.createSymbolicLink(root.resolve("alias.dtd"), first);
    assertFalse(ProjectDtd.sameContents(alias, other));
    Files.createLink(root.resolve("extra.dtd"), first);
    assertFalse(ProjectDtd.sameContents(first, other));
  }
}

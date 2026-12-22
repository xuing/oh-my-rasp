package io.ohmyrasp.agent.xml;

import io.ohmyrasp.agent.hook.HookActivation;
import io.ohmyrasp.agent.net.OutboundUrlRules;
import java.io.IOException;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileTime;
import java.util.Map;

/** A relative DTD with the same bytes as its deployed copy in the current module. */
final class ProjectDtd {
  private static final String MAIN = "src/main/resources/";
  private static final String TEST = "src/test/resources/";
  private static final int LIMIT = 65536;
  private static final long RECHECK_NANOS = 30_000_000_000L;
  // Only one successful pair. No XML text, open handles or per-thread path history.
  private static volatile ProjectDtd last;
  private final Object lifetime = HookActivation.lifetime();
  private final long compared = System.nanoTime();
  private final Map<String, Object> original;
  private final Map<String, Object> deployed;

  private ProjectDtd(Map<String, Object> original, Map<String, Object> deployed) {
    this.original = original;
    this.deployed = deployed;
  }

  static boolean matches(String literal, URI destination, Object input) {
    if (!HookActivation.active() || input == null || literal == null || literal.length() > 512
        || !literal.endsWith(".dtd") || !safeRelative(literal)) return false;
    boolean main = literal.startsWith(MAIN);
    if (!main && !literal.startsWith(TEST)) return false;
    try {
      // A stream has no document URL to anchor a relative identifier. Require the built-in
      // parser, exact working-directory expansion and a class actually loaded from that output.
      if (input.getClass().getClassLoader() != null
          || !"com.sun.org.apache.xerces.internal.xni.parser.XMLInputSource".equals(input.getClass().getName())
          || !destination.getRawPath().equals(destination.getPath())
          || OutboundUrlRules.isProtectedHostFileUrl(destination.toString())) return false;
      Path root = Paths.get("").toAbsolutePath();
      if (root.getClass().getClassLoader() != null || root.getParent() == null
          || !root.resolve(literal).toString().equals(destination.getPath())) return false;
      String output = main ? "target/classes/" : "target/test-classes/";
      URI origin = destination.resolve(root.toString() + "/" + output);
      if (!SystemArchiveOrigins.contains(ClassLoader.getSystemClassLoader(), origin)) return false;
      Path copy = root.resolve(output).resolve(literal.substring((main ? MAIN : TEST).length()));
      return sameContents(root.resolve(literal), copy);
    } catch (IOException | RuntimeException | LinkageError unavailable) {
      return false;
    }
  }

  static boolean safeRelative(String literal) {
    if (literal.isEmpty() || literal.startsWith(".") || literal.startsWith("/")
        || literal.contains("//") || literal.contains("/.")) return false;
    for (int i = 0; i < literal.length(); i++) {
      char c = literal.charAt(i);
      if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
          || c == '-' || c == '_' || c == '.' || c == '/')) return false;
    }
    return true;
  }

  // Do not resolve URLs, expand XML, cache a path-only result or follow links.
  // Recheck file identities and timestamps after the bounded comparison.
  static boolean sameContents(Path source, Path copy) throws IOException {
    Map<String, Object> deployed = regular(copy);
    if (deployed == null) return false;
    Map<String, Object> original = regular(source);
    if (original == null || !deployed.get("size").equals(original.get("size"))
        || deployed.get("fileKey").equals(original.get("fileKey"))) return false;
    ProjectDtd pair = last;
    if (pair != null && pair.lifetime == HookActivation.lifetime()
        && System.nanoTime() - pair.compared < RECHECK_NANOS
        && original.equals(pair.original) && deployed.equals(pair.deployed)) return true;
    int size = ((Long) original.get("size")).intValue();
    try (SeekableByteChannel a = Files.newByteChannel(copy, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);
         SeekableByteChannel b = Files.newByteChannel(source, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
      ByteBuffer first = ByteBuffer.allocate(Math.min(size, 4096));
      ByteBuffer second = ByteBuffer.allocate(first.capacity());
      for (int remaining = size; remaining > 0; remaining -= first.capacity()) {
        int count = Math.min(first.capacity(), remaining);
        if (!chunk(a, first, count) || !chunk(b, second, count) || !first.equals(second)) return false;
      }
      if (a.size() != size || b.size() != size || !original.equals(regular(source))
          || !deployed.equals(regular(copy))) return false;
    }
    long now = System.currentTimeMillis();
    if (cacheable(original, now) && cacheable(deployed, now)) last = new ProjectDtd(original, deployed);
    return true;
  }

  private static boolean chunk(SeekableByteChannel channel, ByteBuffer buffer, int count) throws IOException {
    buffer.clear();
    buffer.limit(count);
    while (buffer.hasRemaining()) if (channel.read(buffer) <= 0) return false;
    buffer.flip();
    return true;
  }

  private static Map<String, Object> regular(Path path) throws IOException {
    if (!path.equals(path.toRealPath())) return null;
    Map<String, Object> attrs = Files.readAttributes(path,
        "unix:fileKey,isRegularFile,nlink,size,lastModifiedTime,ctime", LinkOption.NOFOLLOW_LINKS);
    long size = (Long) attrs.get("size");
    return Boolean.TRUE.equals(attrs.get("isRegularFile")) && attrs.get("fileKey") != null
        && size > 0 && size <= LIMIT && Integer.valueOf(1).equals(attrs.get("nlink"))
        ? attrs : null;
  }

  static boolean cacheable(Map<String, Object> attrs, long now) {
    // Never rely on mtime alone or cache a file still within a recent timestamp tick.
    FileTime change = (FileTime) attrs.get("ctime");
    return change != null && change.toMillis() <= now - 2000
        && !change.equals(FileTime.fromMillis(change.toMillis()));
  }
}

package io.ohmyrasp.agent.file;

import java.io.IOException;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/** Host-path identity and the directory used by a descriptor-relative Unix operation. */
public final class HostFileSystem {
  private HostFileSystem() {}

  public static boolean contains(Object operand) {
    if (!(operand instanceof Path)) return true;
    FileSystem host = FileSystems.getDefault();
    // The built-in host provider takes its own JDK paths. Do not query application path proxies
    // merely to discover that the built-in provider cannot accept them.
    if (host.getClass().getClassLoader() == null && operand.getClass().getClassLoader() != null) return false;
    return ((Path) operand).getFileSystem() == host;
  }

  /**
   * The file that {@code path} names below an open directory.
   *
   * @param directory the number of the directory's descriptor
   * @return {@code path} alone when the system does not say which directory that is
   */
  public static Path below(int directory, Path path) {
    try {
      return Files.readSymbolicLink(Paths.get("/proc/self/fd/" + directory)).resolve(path);
    } catch (IOException | RuntimeException unknown) {
      return path;
    }
  }
}

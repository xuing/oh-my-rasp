package io.ohmyrasp.agent.file;

import java.io.IOException;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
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

  /** A copy onto the same regular file writes no bytes. Do not resolve aliases,
   *  follow links, or query a path implemented by the application. */
  public static boolean selfCopy(Object source, Object target) {
    if (!(source instanceof Path) || !(target instanceof Path)
        || source.getClass() != target.getClass() || source.getClass().getClassLoader() != null) return false;
    try {
      Path path = (Path) source;
      return path.equals(target) && contains(path) && Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS);
    } catch (RuntimeException unavailable) {
      return false;
    }
  }

  public static Path absoluteOperand(Path path, int directoryFd) throws IOException {
    if (path.isAbsolute() || directoryFd < 0) return path.toAbsolutePath();
    Path handle = Paths.get("/proc/self/fd", Integer.toString(directoryFd));
    Path directory = Files.readSymbolicLink(handle);
    return directory.isAbsolute() && Files.isSameFile(directory, handle) ? directory.resolve(path) : null;
  }
}

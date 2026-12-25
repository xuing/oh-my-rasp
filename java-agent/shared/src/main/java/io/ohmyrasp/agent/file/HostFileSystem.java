package io.ohmyrasp.agent.file;

import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Path;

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
}

package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.UseFile.Kept;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** For whom the program keeps files in a place, as far as we have seen. */
final class Keeping {
  private static final int MOST = 1 << 10;
  /** The directories where the program put a file while it served somebody. */
  private static final Set<Path> FOR_CLIENTS = ConcurrentHashMap.newKeySet();

  private Keeping() {}

  /** The program puts {@code file} where it wants to, and somebody is waiting for it. */
  static void put(String file) {
    Path path = path(file);
    Path directory = path == null ? null : named(path.getParent());
    if (directory != null && FOR_CLIENTS.size() < MOST) FOR_CLIENTS.add(directory);
  }

  static Kept at(String file) {
    Path path = path(file);
    if (path == null) return Kept.NOT_KNOWN;
    // Nobody keeps settings where everything may be gone tomorrow.
    Path temporary = path(System.getProperty("java.io.tmpdir"));
    if (temporary != null && path.startsWith(temporary)) return Kept.FOR_CLIENTS;
    if (Settings.hasRead(path)) return Kept.FOR_ITSELF;
    boolean isTheirs = named(path) instanceof Path directory && FOR_CLIENTS.contains(directory)
        || named(path.getParent()) instanceof Path parent && FOR_CLIENTS.contains(parent);
    return isTheirs ? Kept.FOR_CLIENTS : Kept.NOT_KNOWN;
  }

  /** The nearest directory with a name that a person gave it. Below it, most programs sort such files by day or by number. */
  private static Path named(Path directory) {
    Path at = directory;
    while (at != null && at.getFileName() != null && at.getFileName().toString().chars().anyMatch(Character::isDigit)) at = at.getParent();
    return at == null || at.getNameCount() == 0 ? null : at;
  }

  /** The place that {@code text} means, or null when it means none. */
  static Path path(String text) {
    try {
      return text == null ? null : Path.of(text).toAbsolutePath().normalize();
    } catch (InvalidPathException unusable) {
      return null;
    }
  }
}

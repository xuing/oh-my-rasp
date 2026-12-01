package io.ohmyrasp.agent.util;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.Map;

/**
 * Ownership, permission, ancestor-directory, and symlink verification for local daemon control
 * documents, secret semantic-broker bootstrap files, and Unix domain sockets.
 *
 * <p>Walks every ancestor from root down to the parent directory, validates ownership and mode
 * before AND after opening with {@link LinkOption#NOFOLLOW_LINKS}, and fails closed whenever POSIX
 * trust cannot be established. Plain Java 8, zero {@code invokedynamic}, preload-safe {@code
 * <clinit>}.
 */
public final class TrustedControlFiles {
  private static final int UNRESOLVED_UID = -2;
  private static volatile int cachedProcessUid = UNRESOLVED_UID;

  private TrustedControlFiles() {}

  /**
   * Returns {@code true} iff {@code path} is a regular, non-symlink file in a trusted ancestor
   * chain with safe write permissions and a trusted owner.
   */
  public static boolean isTrustedFile(Path path, Integer expectedDaemonUid) {
    return inspectTrustedPath(path, expectedDaemonUid, false, false) != null;
  }

  /**
   * Returns {@code true} iff {@code path} is a regular, non-symlink secret file (such as {@code
   * decision-broker.json}) with no group/world write bits and no world read bit ({@code 0600} or
   * {@code 0640}), owned by a trusted principal in a trusted ancestor chain.
   */
  public static boolean isTrustedSecretFile(Path path, Integer expectedDaemonUid) {
    return inspectTrustedPath(path, expectedDaemonUid, false, true) != null;
  }

  /**
   * Returns {@code true} iff {@code path} is a non-symlink, non-world-writable Unix domain socket
   * owned by a trusted principal in a trusted ancestor chain.
   */
  public static boolean isTrustedUnixSocket(Path path, Integer expectedDaemonUid) {
    return inspectTrustedPath(path, expectedDaemonUid, true, false) != null;
  }

  /** Convenience overload reading a non-secret control file ({@code secretFile = false}). */
  public static String readTrustedFile(Path path, int maxBytes, Integer expectedDaemonUid)
      throws IOException {
    return readTrustedFile(path, maxBytes, expectedDaemonUid, false);
  }

  /**
   * Reads a bounded UTF-8 file using {@link LinkOption#NOFOLLOW_LINKS} after validating full
   * ancestor trust, file permissions, and owner, and re-verifies {@code (dev, ino, uid, mode)}
   * after reading to detect path replacement.
   *
   * <p>Throws {@link NoSuchFileException} if {@code path} does not exist. Returns {@code null} when
   * the file exists but is untrusted or changed during the read.
   */
  public static String readTrustedFile(
      Path path, int maxBytes, Integer expectedDaemonUid, boolean secretFile) throws IOException {
    if (path == null) {
      return null;
    }
    if (Files.notExists(path, LinkOption.NOFOLLOW_LINKS)) {
      throw new NoSuchFileException(path.toString());
    }
    FileIdentity before = inspectTrustedPath(path, expectedDaemonUid, false, secretFile);
    if (before == null) {
      return null;
    }
    FileChannel channel = openReadNoFollow(path);
    byte[] data;
    int length;
    try {
      data = new byte[Math.min(8192, maxBytes + 1)];
      length = 0;
      while (true) {
        if (length == data.length) {
          if (length > maxBytes) {
            throw new IllegalArgumentException("trusted document larger than its bound");
          }
          data = Arrays.copyOf(data, (int) Math.min(2L * data.length, maxBytes + 1L));
        }
        int read = channel.read(ByteBuffer.wrap(data, length, data.length - length));
        if (read < 0) {
          break;
        }
        length += read;
      }
    } finally {
      channel.close();
    }
    FileIdentity after = inspectTrustedPath(path, expectedDaemonUid, false, secretFile);
    if (after == null || !before.sameIdentity(after)) {
      return null;
    }
    return ControlDocument.decodeUtf8(data, length);
  }

  /** Opens {@code path} for reading without following symlinks when the filesystem supports it. */
  public static FileChannel openReadNoFollow(Path path) throws IOException {
    if (Files.isSymbolicLink(path)) {
      throw new IOException("refusing symlink: " + path);
    }
    return FileChannel.open(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);
  }

  private static FileIdentity inspectTrustedPath(
      Path path, Integer expectedDaemonUid, boolean expectSocket, boolean secretFile) {
    if (path == null) {
      return null;
    }
    try {
      Path absPath = path.toAbsolutePath().normalize();
      Path parent = absPath.getParent();
      if (parent == null) {
        return null;
      }
      Map<String, Object> attrs =
          Files.readAttributes(
              absPath,
              "unix:dev,ino,uid,gid,mode,isSymbolicLink,isRegularFile,isOther",
              LinkOption.NOFOLLOW_LINKS);
      if (Boolean.TRUE.equals(attrs.get("isSymbolicLink"))) {
        return null;
      }
      if (expectSocket) {
        if (!Boolean.TRUE.equals(attrs.get("isOther"))) {
          return null;
        }
      } else if (!Boolean.TRUE.equals(attrs.get("isRegularFile"))) {
        return null;
      }
      int mode = intAttr(attrs, "mode") & 0777;
      int fileUid = intAttr(attrs, "uid");
      long dev = longAttr(attrs, "dev");
      long ino = longAttr(attrs, "ino");
      if (fileUid < 0 || dev == Long.MIN_VALUE || ino == Long.MIN_VALUE) {
        return null;
      }
      // Never trust a world-writable file or socket.
      if ((mode & 0002) != 0) {
        return null;
      }
      // Secret token-bearing files (decision-broker.json) must NEVER be world-readable or
      // group/world-writable (only 0600 or 0640).
      if (secretFile && (mode & 0026) != 0) {
        return null;
      }
      int curUid = currentProcessUid();
      if (expectedDaemonUid != null && fileUid != expectedDaemonUid.intValue()) {
        return null;
      }

      // Walk and verify every ancestor directory from root down to `parent`.
      AncestorCheck ancestor = verifyAncestors(parent, fileUid, curUid, expectedDaemonUid);
      if (!ancestor.trusted) {
        return null;
      }

      // Non-secret regular files reject group-writable bits EXCEPT inside a strictly owner-private
      // (0700) directory owned by the same user (where no group member can traverse the parent,
      // e.g. JUnit @TempDir under Linux UPG umask 0002).
      if (!expectSocket && !secretFile && (mode & 0020) != 0) {
        boolean strictlyPrivateParent =
            ancestor.parentPrivateToOwner
                && curUid >= 0
                && fileUid == curUid
                && ancestor.parentUid == fileUid;
        if (!strictlyPrivateParent) {
          return null;
        }
      }

      if (expectedDaemonUid != null) {
        return new FileIdentity(dev, ino, fileUid, mode);
      }

      if (ancestor.hasWorldWritableStickyAncestor) {
        // Inside a world-writable sticky directory (such as /tmp): only trust files owned by the
        // current JVM user or root so another local account cannot hijack the path.
        if (fileUid == 0 || (curUid >= 0 && fileUid == curUid)) {
          return new FileIdentity(dev, ino, fileUid, mode);
        }
        return null;
      }

      // Dedicated non-world-writable directory hierarchy (e.g. /run/ohmyrasp 0750 daemon:group):
      // allow same-UID, root, or cross-UID daemon owning both the immediate parent dir and file.
      if (fileUid == 0 || (curUid >= 0 && fileUid == curUid)) {
        return new FileIdentity(dev, ino, fileUid, mode);
      }
      if (fileUid == ancestor.parentUid || ancestor.parentUid == 0) {
        return new FileIdentity(dev, ino, fileUid, mode);
      }
      return null;
    } catch (Throwable err) {
      // Fail closed when POSIX attributes or ancestor verification are unavailable.
      return null;
    }
  }

  private static AncestorCheck verifyAncestors(
      Path parent, int fileUid, int curUid, Integer expectedDaemonUid) throws IOException {
    Path root = parent.getRoot();
    if (root == null) {
      return AncestorCheck.UNTRUSTED;
    }
    int nameCount = parent.getNameCount();
    Path current = root;
    boolean seenStickyWorldWritable = false;
    int lastDirUid = -1;
    boolean lastDirPrivateToOwner = false;

    for (int i = -1; i < nameCount; i++) {
      if (i >= 0) {
        current = current.resolve(parent.getName(i));
      }
      Map<String, Object> linkAttrs =
          Files.readAttributes(
              current, "unix:uid,mode,isSymbolicLink,isDirectory", LinkOption.NOFOLLOW_LINKS);
      boolean isLast = (i == nameCount - 1);
      if (Boolean.TRUE.equals(linkAttrs.get("isSymbolicLink"))) {
        // Permit system root-owned symlinks (such as /var/run -> /run or /tmp -> /private/tmp)
        // only when the symlink itself is owned by root (uid 0) and is not the leaf parent unless
        // its resolved target also passes every directory check.
        int symUid = intAttr(linkAttrs, "uid");
        if (symUid != 0) {
          return AncestorCheck.UNTRUSTED;
        }
        Path resolved = current.toRealPath();
        Map<String, Object> targetAttrs =
            Files.readAttributes(
                resolved, "unix:uid,mode,isDirectory", LinkOption.NOFOLLOW_LINKS);
        if (!Boolean.TRUE.equals(targetAttrs.get("isDirectory"))) {
          return AncestorCheck.UNTRUSTED;
        }
        int dirUid = intAttr(targetAttrs, "uid");
        int fullMode = intAttr(targetAttrs, "mode");
        DirStatus status =
            checkDirectoryTrust(dirUid, fullMode, isLast, fileUid, curUid, expectedDaemonUid);
        if (!status.ok) {
          return AncestorCheck.UNTRUSTED;
        }
        if (status.stickyWorldWritable) {
          seenStickyWorldWritable = true;
        }
        lastDirUid = dirUid;
        lastDirPrivateToOwner = status.privateToOwner;
        current = resolved;
        continue;
      }

      if (!Boolean.TRUE.equals(linkAttrs.get("isDirectory"))) {
        return AncestorCheck.UNTRUSTED;
      }
      int dirUid = intAttr(linkAttrs, "uid");
      int fullMode = intAttr(linkAttrs, "mode");
      DirStatus status =
          checkDirectoryTrust(dirUid, fullMode, isLast, fileUid, curUid, expectedDaemonUid);
      if (!status.ok) {
        return AncestorCheck.UNTRUSTED;
      }
      if (status.stickyWorldWritable) {
        seenStickyWorldWritable = true;
      }
      lastDirUid = dirUid;
      lastDirPrivateToOwner = status.privateToOwner;
    }

    return new AncestorCheck(true, seenStickyWorldWritable, lastDirUid, lastDirPrivateToOwner);
  }

  private static DirStatus checkDirectoryTrust(
      int dirUid,
      int fullMode,
      boolean isImmediateParent,
      int fileUid,
      int curUid,
      Integer expectedDaemonUid) {
    if (dirUid < 0 || fullMode < 0) {
      return DirStatus.UNTRUSTED;
    }
    int perm = fullMode & 07777;
    boolean worldWritable = (perm & 0002) != 0;
    boolean groupWritable = (perm & 0020) != 0;
    boolean sticky = (perm & 01000) != 0;
    boolean privateToOwner = (perm & 0077) == 0;

    if (worldWritable) {
      // Only root-owned sticky directories (e.g. /tmp 1777) are acceptable world-writable
      // ancestors; never trust a non-sticky or non-root world-writable directory.
      if (sticky && dirUid == 0) {
        return new DirStatus(true, true, false);
      }
      return DirStatus.UNTRUSTED;
    }
    if (groupWritable) {
      // Reject group-writable directories (including intermediate ancestors) so another group
      // member cannot swap files or subtrees along the path.
      return DirStatus.UNTRUSTED;
    }
    boolean ownerTrusted =
        dirUid == 0
            || (curUid >= 0 && dirUid == curUid)
            || (expectedDaemonUid != null && dirUid == expectedDaemonUid.intValue())
            || (isImmediateParent && dirUid == fileUid);
    if (!ownerTrusted) {
      return DirStatus.UNTRUSTED;
    }
    return new DirStatus(true, false, privateToOwner);
  }

  private static int intAttr(Map<String, Object> attrs, String key) {
    Object val = attrs.get(key);
    return val instanceof Number ? ((Number) val).intValue() : -1;
  }

  private static long longAttr(Map<String, Object> attrs, String key) {
    Object val = attrs.get(key);
    return val instanceof Number ? ((Number) val).longValue() : Long.MIN_VALUE;
  }

  /**
   * Resolves the JVM process's effective Unix UID cleanly without tripping over {@code /proc/self}
   * symlink ownership ({@code 65534} in user namespaces).
   */
  static int currentProcessUid() {
    int cached = cachedProcessUid;
    if (cached != UNRESOLVED_UID) {
      return cached;
    }
    int resolved = parseUidFromProcSelfStatus();
    if (resolved < 0) {
      try {
        Path procSelf = Paths.get("/proc/self");
        if (Files.exists(procSelf)) {
          // Intentionally follow /proc/self -> /proc/<pid> (never NOFOLLOW_LINKS on /proc/self).
          Object uid = Files.getAttribute(procSelf, "unix:uid");
          if (uid instanceof Number) {
            resolved = ((Number) uid).intValue();
          }
        }
      } catch (Throwable ignored) {
        resolved = -1;
      }
    }
    cachedProcessUid = resolved;
    return resolved;
  }

  private static int parseUidFromProcSelfStatus() {
    try {
      Path statusPath = Paths.get("/proc/self/status");
      if (!Files.isReadable(statusPath)) {
        return -1;
      }
      byte[] raw = Files.readAllBytes(statusPath);
      String text = new String(raw, StandardCharsets.US_ASCII);
      int pos = 0;
      int len = text.length();
      while (pos < len) {
        int nl = text.indexOf('\n', pos);
        int end = nl < 0 ? len : nl;
        if (end - pos > 4 && text.startsWith("Uid:", pos)) {
          // Format: "Uid:\t<real>\t<effective>\t<saved>\t<fs>"
          String rest = text.substring(pos + 4, end).trim();
          int firstUidEnd = 0;
          while (firstUidEnd < rest.length() && rest.charAt(firstUidEnd) > ' ') {
            firstUidEnd++;
          }
          int effStart = firstUidEnd;
          while (effStart < rest.length() && rest.charAt(effStart) <= ' ') {
            effStart++;
          }
          int effEnd = effStart;
          while (effEnd < rest.length() && rest.charAt(effEnd) > ' ') {
            effEnd++;
          }
          String uidStr = effStart < effEnd ? rest.substring(effStart, effEnd) : rest.substring(0, firstUidEnd);
          int parsed = Integer.parseInt(uidStr);
          return parsed >= 0 ? parsed : -1;
        }
        pos = end + 1;
      }
    } catch (Throwable ignored) {
      // Fall through to /proc/self stat fallback.
    }
    return -1;
  }

  private static final class FileIdentity {
    final long dev;
    final long ino;
    final int uid;
    final int mode;

    FileIdentity(long dev, long ino, int uid, int mode) {
      this.dev = dev;
      this.ino = ino;
      this.uid = uid;
      this.mode = mode;
    }

    boolean sameIdentity(FileIdentity other) {
      return other != null
          && this.dev == other.dev
          && this.ino == other.ino
          && this.uid == other.uid
          && this.mode == other.mode;
    }
  }

  private static final class AncestorCheck {
    static final AncestorCheck UNTRUSTED = new AncestorCheck(false, false, -1, false);
    final boolean trusted;
    final boolean hasWorldWritableStickyAncestor;
    final int parentUid;
    final boolean parentPrivateToOwner;

    AncestorCheck(
        boolean trusted,
        boolean hasWorldWritableStickyAncestor,
        int parentUid,
        boolean parentPrivateToOwner) {
      this.trusted = trusted;
      this.hasWorldWritableStickyAncestor = hasWorldWritableStickyAncestor;
      this.parentUid = parentUid;
      this.parentPrivateToOwner = parentPrivateToOwner;
    }
  }

  private static final class DirStatus {
    static final DirStatus UNTRUSTED = new DirStatus(false, false, false);
    final boolean ok;
    final boolean stickyWorldWritable;
    final boolean privateToOwner;

    DirStatus(boolean ok, boolean stickyWorldWritable, boolean privateToOwner) {
      this.ok = ok;
      this.stickyWorldWritable = stickyWorldWritable;
      this.privateToOwner = privateToOwner;
    }
  }
}

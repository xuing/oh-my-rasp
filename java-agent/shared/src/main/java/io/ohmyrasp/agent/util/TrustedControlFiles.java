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
    return inspectTrustedPath(path, expectedDaemonUid, false, false, null) != null;
  }

  /**
   * Returns {@code true} iff {@code path} is a regular, non-symlink secret file (such as {@code
   * decision-broker.json}) with no group/world write bits and no world read bit ({@code 0600} or
   * {@code 0640}), owned by a trusted principal in a trusted ancestor chain.
   */
  public static boolean isTrustedSecretFile(Path path, Integer expectedDaemonUid) {
    return inspectTrustedPath(path, expectedDaemonUid, false, true, null) != null;
  }

  /**
   * Returns {@code true} iff {@code path} is a non-symlink, non-world-writable Unix domain socket
   * owned by a trusted principal in a trusted ancestor chain.
   */
  public static boolean isTrustedUnixSocket(Path path, Integer expectedDaemonUid) {
    return inspectTrustedPath(path, expectedDaemonUid, true, false, null) != null;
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
    return readTrustedFile(path, maxBytes, expectedDaemonUid, secretFile, null);
  }

  /** As above. Where it returns {@code null}, {@code why[0]} says to a person what is wrong, unless {@code why} is null. */
  public static String readTrustedFile(
      Path path, int maxBytes, Integer expectedDaemonUid, boolean secretFile, String[] why)
      throws IOException {
    if (path == null) {
      return null;
    }
    if (Files.notExists(path, LinkOption.NOFOLLOW_LINKS)) {
      throw new NoSuchFileException(path.toString());
    }
    FileIdentity before = inspectTrustedPath(path, expectedDaemonUid, false, secretFile, why);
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
    FileIdentity after = inspectTrustedPath(path, expectedDaemonUid, false, secretFile, why);
    if (after == null) {
      return null;
    }
    if (!before.sameIdentity(after)) {
      refuse(why, "it was replaced while it was read");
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
      Path path, Integer expectedDaemonUid, boolean expectSocket, boolean secretFile, String[] why) {
    if (path == null) {
      return null;
    }
    try {
      Path absPath = path.toAbsolutePath().normalize();
      Path parent = absPath.getParent();
      if (parent == null) {
        return refuse(why, "it is not in a directory");
      }
      Map<String, Object> attrs =
          Files.readAttributes(
              absPath,
              "unix:dev,ino,uid,gid,mode,isSymbolicLink,isRegularFile,isOther",
              LinkOption.NOFOLLOW_LINKS);
      if (Boolean.TRUE.equals(attrs.get("isSymbolicLink"))) {
        return refuse(why, "it is a symbolic link");
      }
      if (expectSocket) {
        if (!Boolean.TRUE.equals(attrs.get("isOther"))) {
          return refuse(why, "it is not a socket");
        }
      } else if (!Boolean.TRUE.equals(attrs.get("isRegularFile"))) {
        return refuse(why, "it is not a regular file");
      }
      int mode = intAttr(attrs, "mode") & 0777;
      int fileUid = intAttr(attrs, "uid");
      long dev = longAttr(attrs, "dev");
      long ino = longAttr(attrs, "ino");
      if (fileUid < 0 || dev == Long.MIN_VALUE || ino == Long.MIN_VALUE) {
        return refuse(why, "its owner is not known");
      }
      // Never trust a world-writable file or socket.
      if ((mode & 0002) != 0) {
        return refuse(why, "every user can write it");
      }
      // Secret token-bearing files (decision-broker.json) must NEVER be world-readable or
      // group/world-writable (only 0600 or 0640).
      if (secretFile && (mode & 0026) != 0) {
        return refuse(why, "other users can read or write it");
      }
      int curUid = currentProcessUid();
      if (expectedDaemonUid != null && fileUid != expectedDaemonUid.intValue()) {
        return refuse(why, "it belongs to user " + fileUid + " and not to the daemon's user " + expectedDaemonUid);
      }

      // Walk and verify every ancestor directory from root down to `parent`.
      AncestorCheck ancestor = verifyAncestors(parent, fileUid, curUid, expectedDaemonUid);
      if (ancestor.refusal != null) {
        return refuse(why, ancestor.refusal);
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
          return refuse(why, "its group can write it");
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
        return refuse(why, "it is in a directory where every user can write, and belongs to user " + fileUid
            + ", who is neither root nor the user of this JVM (" + curUid + ")");
      }

      // Dedicated non-world-writable directory hierarchy (e.g. /run/ohmyrasp 0750 daemon:group):
      // allow same-UID, root, or cross-UID daemon owning both the immediate parent dir and file.
      if (fileUid == 0 || (curUid >= 0 && fileUid == curUid)) {
        return new FileIdentity(dev, ino, fileUid, mode);
      }
      if (fileUid == ancestor.parentUid || ancestor.parentUid == 0) {
        return new FileIdentity(dev, ino, fileUid, mode);
      }
      return refuse(why, "it belongs to user " + fileUid + " and its directory to user " + ancestor.parentUid);
    } catch (Throwable err) {
      // Fail closed when POSIX attributes or ancestor verification are unavailable.
      return refuse(why, "its owner and permissions cannot be read (" + err.getClass().getSimpleName() + ")");
    }
  }

  /** No identity, and the reason for the person who has to repair it. */
  private static FileIdentity refuse(String[] why, String reason) {
    if (why != null) {
      why[0] = reason;
    }
    return null;
  }

  private static AncestorCheck verifyAncestors(
      Path parent, int fileUid, int curUid, Integer expectedDaemonUid) throws IOException {
    Path root = parent.getRoot();
    if (root == null) {
      return AncestorCheck.refused("its path has no root");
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
          return AncestorCheck.refused(current + " is a symbolic link that root does not own");
        }
        Path resolved = current.toRealPath();
        Map<String, Object> targetAttrs =
            Files.readAttributes(
                resolved, "unix:uid,mode,isDirectory", LinkOption.NOFOLLOW_LINKS);
        if (!Boolean.TRUE.equals(targetAttrs.get("isDirectory"))) {
          return AncestorCheck.refused(resolved + " is not a directory");
        }
        int dirUid = intAttr(targetAttrs, "uid");
        int fullMode = intAttr(targetAttrs, "mode");
        DirStatus status =
            checkDirectoryTrust(dirUid, fullMode, isLast, fileUid, curUid, expectedDaemonUid);
        if (status.refusal != null) {
          return AncestorCheck.refused("directory " + resolved + " " + status.refusal);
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
        return AncestorCheck.refused(current + " is not a directory");
      }
      int dirUid = intAttr(linkAttrs, "uid");
      int fullMode = intAttr(linkAttrs, "mode");
      DirStatus status =
          checkDirectoryTrust(dirUid, fullMode, isLast, fileUid, curUid, expectedDaemonUid);
      if (status.refusal != null) {
        return AncestorCheck.refused("directory " + current + " " + status.refusal);
      }
      if (status.stickyWorldWritable) {
        seenStickyWorldWritable = true;
      }
      lastDirUid = dirUid;
      lastDirPrivateToOwner = status.privateToOwner;
    }

    return new AncestorCheck(null, seenStickyWorldWritable, lastDirUid, lastDirPrivateToOwner);
  }

  private static DirStatus checkDirectoryTrust(
      int dirUid,
      int fullMode,
      boolean isImmediateParent,
      int fileUid,
      int curUid,
      Integer expectedDaemonUid) {
    if (dirUid < 0 || fullMode < 0) {
      return DirStatus.refused("has an owner or permissions that are not known");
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
        return new DirStatus(null, true, false);
      }
      return DirStatus.refused("can be written by every user");
    }
    if (groupWritable) {
      // Reject group-writable directories (including intermediate ancestors) so another group
      // member cannot swap files or subtrees along the path.
      return DirStatus.refused("can be written by its group");
    }
    boolean ownerTrusted =
        dirUid == 0
            || (curUid >= 0 && dirUid == curUid)
            || (expectedDaemonUid != null && dirUid == expectedDaemonUid.intValue())
            || (isImmediateParent && dirUid == fileUid);
    if (!ownerTrusted) {
      return DirStatus.refused("belongs to user " + dirUid + ", who is neither root nor the user of this JVM (" + curUid + ")");
    }
    return new DirStatus(null, false, privateToOwner);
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
    /** Why the directories are not trusted; null when they are. */
    final String refusal;
    final boolean hasWorldWritableStickyAncestor;
    final int parentUid;
    final boolean parentPrivateToOwner;

    AncestorCheck(
        String refusal,
        boolean hasWorldWritableStickyAncestor,
        int parentUid,
        boolean parentPrivateToOwner) {
      this.refusal = refusal;
      this.hasWorldWritableStickyAncestor = hasWorldWritableStickyAncestor;
      this.parentUid = parentUid;
      this.parentPrivateToOwner = parentPrivateToOwner;
    }

    static AncestorCheck refused(String why) {
      return new AncestorCheck(why, false, -1, false);
    }
  }

  private static final class DirStatus {
    /** Why the directory is not trusted; null when it is. */
    final String refusal;
    final boolean stickyWorldWritable;
    final boolean privateToOwner;

    DirStatus(String refusal, boolean stickyWorldWritable, boolean privateToOwner) {
      this.refusal = refusal;
      this.stickyWorldWritable = stickyWorldWritable;
      this.privateToOwner = privateToOwner;
    }

    static DirStatus refused(String why) {
      return new DirStatus(why, false, false);
    }
  }
}

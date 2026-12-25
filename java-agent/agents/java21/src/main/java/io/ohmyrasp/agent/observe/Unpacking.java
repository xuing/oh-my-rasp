package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.file.HostFileSystem;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import java.lang.ref.WeakReference;
import java.nio.file.Path;
import java.util.List;
import java.util.zip.ZipEntry;

/**
 * The entry of an archive that a thread is unpacking. Its name is the word of whoever made the archive. It counts until the
 * program goes on in the same archive. Meanwhile it may read others: every class that it loads comes out of one.
 */
public final class Unpacking {
  private static final ThreadLocal<Unpacking> CURRENT = new ThreadLocal<>();
  /** What libraries call the name of a member. */
  private static final List<String> NAMES = List.of("getName", "getFileName", "getFileNameString");

  private final String name;
  private final WeakReference<Object> archive;

  private Unpacking(String name, Object archive) {
    this.name = name;
    this.archive = new WeakReference<>(archive);
  }

  /** The program goes on to {@code entry} of {@code archive}, or has come to the end when it is null. */
  public static void entry(Object entry, Object archive) {
    // The class of an entry may be the program's own, and what its methods say is not what stands in the archive.
    begin(!(entry instanceof ZipEntry known) ? null : known.getClass() == ZipEntry.class ? known.getName() : new ZipEntry(known).getName(), archive);
  }

  /** The program got {@code stream} for the entry that {@code archive} knows as {@code name}. */
  public static void found(Object stream, String name, Object archive) {
    begin(stream == null ? null : name, archive);
  }

  /**
   * A library that reads archives by itself goes on to {@code member} of {@code archive}, or has come to the end when it is
   * null. No class comes out of these, so whatever was unpacked before is over.
   *
   * @param member an object of that library, or a path in a file system that is an archive
   */
  public static void member(Object member, Object archive) {
    if (member == null) closed(archive);
    if (member == null || AgentOwnIo.active() || member instanceof Path && HostFileSystem.contains(member)) return;
    String name = nameOf(member);
    if (name == null) return;
    CURRENT.remove();
    begin(name, member instanceof Path path ? path.getFileSystem() : archive);
  }

  private static String nameOf(Object member) {
    if (member instanceof Path) {
      String path = Ask.text(member);
      return path.startsWith("/") ? path.substring(1) : path;
    }
    for (String question : NAMES) if (Ask.of(member, question) instanceof String name) return name;
    return null;
  }

  private static void begin(String name, Object archive) {
    // The agent reads its own archive as well.
    if (AgentOwnIo.active()) return;
    if (name == null || !leadsElsewhere(name)) closed(archive);
    else CURRENT.set(new Unpacking(name, archive));
  }

  /** The program is done with {@code archive}. */
  public static void closed(Object archive) {
    Unpacking current = CURRENT.get();
    if (current != null && current.archive.get() == archive && !AgentOwnIo.active()) CURRENT.remove();
  }

  static void forget() {
    CURRENT.remove();
  }

  /** The name of the entry, when it leads out of the directory that the program unpacks into, or null. */
  static String name() {
    Unpacking current = CURRENT.get();
    return current == null || current.archive.get() == null ? null : current.name;
  }

  private static boolean leadsElsewhere(String name) {
    return name.contains("..") || name.startsWith("/") || name.startsWith("\\") || name.indexOf(':') == 1;
  }
}

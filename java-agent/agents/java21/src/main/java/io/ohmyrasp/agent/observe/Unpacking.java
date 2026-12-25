package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.runtime.AgentOwnIo;
import java.lang.ref.WeakReference;
import java.util.zip.ZipEntry;

/** The entry of an archive that a thread is unpacking. Its name is the word of whoever made the archive. */
public final class Unpacking {
  private static final ThreadLocal<Unpacking> CURRENT = new ThreadLocal<>();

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

  private static void begin(String name, Object archive) {
    // The agent reads its own archive as well.
    if (AgentOwnIo.active()) return;
    if (name == null || !leadsElsewhere(name)) CURRENT.remove();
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

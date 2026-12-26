package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.file.HostFileSystem;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import io.ohmyrasp.agent.util.ThreadMark;
import java.io.File;
import java.io.IOException;
import java.lang.ref.WeakReference;
import java.nio.file.FileSystem;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Enumeration;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * An archive that a thread is unpacking, and the member at which it is. The names in there are the word of whoever made the
 * archive. A member counts until the program goes on in the same archive. Meanwhile it may read others: every class that it
 * loads comes out of one.
 */
public final class Unpacking {
  /** To write what is in a member, a program loads classes out of fewer archives than this. */
  private static final int KEPT = 8;
  /** What libraries call the name of a member. */
  private static final List<String> NAMES = List.of("getName", "getFileName", "getFileNameString");
  /** The archives of this thread, beginning with the one that it read last. */
  private static final ThreadLocal<Deque<Unpacking>> HERE = new ThreadLocal<>();

  private final WeakReference<Object> archive;
  /** The member, or null when the program is between two of them. */
  private String name;
  private boolean isAsked;
  private WeakReference<Sent> message = new WeakReference<>(null);
  private Set<String> applications;

  private Unpacking(Object archive) {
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
    if (HERE.get() instanceof Deque<Unpacking> here) for (Unpacking each : here) each.name = null;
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
    Unpacking known = of(archive);
    if (known == null && name == null) return;
    Deque<Unpacking> here = HERE.get();
    if (here == null) HERE.set(here = new ArrayDeque<>());
    if (known == null) known = new Unpacking(archive);
    else here.remove(known);
    known.name = name;
    here.addFirst(known);
    if (here.size() > KEPT) here.removeLast();
  }

  private static Unpacking of(Object archive) {
    if (HERE.get() instanceof Deque<Unpacking> here) for (Unpacking each : here) if (each.archive.get() == archive) return each;
    return null;
  }

  /** The program is done with the member of {@code archive} at which it was. */
  public static void closed(Object archive) {
    if (!AgentOwnIo.active() && of(archive) instanceof Unpacking known) known.name = null;
  }

  static void forget() {
    HERE.remove();
  }

  /** What this thread is unpacking into {@code file}, or null. A program chooses the directory, and mostly keeps the name. */
  static Unpacking into(String file) {
    if (!(HERE.get() instanceof Deque<Unpacking> here)) return null;
    for (Unpacking each : here) if (each.name != null && each.archive.get() != null && (each.leadsElsewhere() || last(each.name).equals(last(file)))) return each;
    return null;
  }

  private static String last(String path) {
    return path.substring(Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\')) + 1);
  }

  /** The name of the member. */
  String name() {
    return name;
  }

  /** Whether the name leads out of the directory that the program unpacks into. */
  boolean leadsElsewhere() {
    return name.contains("..") || name.startsWith("/") || name.startsWith("\\") || name.indexOf(':') == 1;
  }

  /** Where the archive lies, or null when the program reads it from somewhere else, or with a library that does not say it. */
  private File file() {
    Object known = archive.get();
    return known instanceof ZipFile zip ? new File(zip.getName()) : known instanceof FileSystem ? new File(Ask.text(known)) : null;
  }

  /** Whether we can find out who sent the archive. */
  boolean isKnown() {
    return file() != null;
  }

  /** Who sent the archive lately, as somebody who says the name of the member, or null when nobody did. */
  Sent sender() {
    if (!isAsked) {
      isAsked = true;
      if (file() instanceof File file && SentFile.at(file) instanceof SentFile sent) message = new WeakReference<>(sent.message);
    }
    Sent sender = message.get();
    return sender == null ? null : new SentFile(sender, name);
  }

  /**
   * The directory of the application to which {@code file} belongs when that comes with the archive, or null when the program
   * had one there before. Then the archive only adds to it.
   */
  Path application(String file) {
    String path = file.replace('\\', '/');
    if (!path.endsWith('/' + name)) return null;
    for (String within : applications()) {
      Path directory = name.startsWith(within) ? Keeping.path(path.substring(0, path.length() - name.length()) + within) : null;
      if (directory != null && WebRoots.isFree(directory)) return directory;
    }
    return null;
  }

  /** Where in the archive there are applications, those first that hold others. Each has the same directory. */
  private Set<String> applications() {
    if (applications != null) return applications;
    applications = new TreeSet<>();
    File file = file();
    if (file == null) return applications;
    ThreadMark entered = AgentOwnIo.enter();
    try (var all = new ZipFile(file)) {
      for (Enumeration<? extends ZipEntry> members = all.entries(); members.hasMoreElements(); ) {
        String member = members.nextElement().getName();
        int begins = ('/' + member).indexOf("/WEB-INF/");
        if (begins >= 0) applications.add(member.substring(0, begins));
      }
    } catch (IOException | RuntimeException unreadable) {
      // The program cannot read it either, or does it in its own way.
    } finally {
      AgentOwnIo.exit(entered);
    }
    return applications;
  }
}

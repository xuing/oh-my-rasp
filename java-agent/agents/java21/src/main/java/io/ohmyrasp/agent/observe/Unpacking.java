package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Written;
import io.ohmyrasp.agent.file.HostFileSystem;
import io.ohmyrasp.agent.hook.ServedRequest;
import io.ohmyrasp.agent.http.Packed;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import io.ohmyrasp.agent.util.ThreadMark;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.lang.ref.WeakReference;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystem;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.Enumeration;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;

/**
 * An archive that a thread is unpacking, and the member at which it is. The names in there are the word of whoever made the
 * archive. A member counts until the program goes on in the same archive. Meanwhile it may read others: every class that it
 * loads comes out of one.
 */
public final class Unpacking {
  /** To write what is in a member, a program loads classes out of fewer archives than this. */
  private static final int KEPT = 8;
  /** An archive with the parts of a product may hold others. */
  private static final int DEEPEST = 3;
  /** To open one is as much work as to unpack so many bytes. */
  private static final int OPENING = 1 << 10;
  /** How an archive begins, a class or a library of macOS for several machines, one for a single machine, and one of Linux. */
  private static final Set<Integer> CODE = Set.of(0x504B0304, 0xCAFEBABE, 0xCFFAEDFE, 0x7F454C46);
  /** And one of Windows, with the first half. */
  private static final int WINDOWS_CODE = 0x4D5A;
  /** What libraries call the name of a member. */
  private static final List<String> NAMES = List.of("getName", "getFileName", "getFileNameString");
  /** The archives of this thread, beginning with the one that it read last. */
  private static final ThreadLocal<Deque<Unpacking>> HERE = new ThreadLocal<>();
  /** The file that this thread opened last to read it. */
  private static final ThreadLocal<String> OPENED = new ThreadLocal<>();

  private final WeakReference<Object> archive;
  /** The file that the thread had opened when it began to read the archive, or null. */
  private final String opened = OPENED.get();
  /** The member, or null when the program is between two of them. */
  private String name;
  /** The member to which it came first. */
  private String first;
  private boolean isAsked;
  /** Where the archive probably lies, for a library that does not say it. */
  private File place;
  private boolean isPlaced;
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
    if (known.first == null) known.first = name;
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

  /** This thread is going to read {@code file}. */
  static void opened(String file) {
    OPENED.set(file);
  }

  static void forget() {
    HERE.remove();
    OPENED.remove();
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

  /** Where the archive lies, or null when the program reads it from somewhere else. */
  private File file() {
    Object known = archive.get();
    if (known instanceof ZipFile zip) return new File(zip.getName());
    if (known instanceof FileSystem) return new File(Ask.text(known));
    if (!isPlaced) place = likely();
    isPlaced = true;
    return place;
  }

  /** Whether we can find out who sent the archive. */
  boolean isKnown() {
    return file() != null;
  }

  /** Who sent the archive lately, as somebody who says the name of the member, or null when nobody did. */
  Sent sender() {
    if (!isAsked) {
      isAsked = true;
      File file = file();
      if (file == null) message = new WeakReference<>(beingRead());
      else if (SentFile.at(file) instanceof SentFile sent) message = new WeakReference<>(sent.message);
    }
    Sent sender = message.get();
    return sender == null ? null : new SentFile(sender, name);
  }

  /** The file that this thread opened just before, when that is an archive with this member in it, or null. */
  private File likely() {
    if (opened == null) return null;
    ThreadMark entered = AgentOwnIo.enter();
    try (var all = new ZipFile(opened)) {
      return all.getEntry(name) == null ? null : new File(opened);
    } catch (IOException | RuntimeException other) {
      return null;
    } finally {
      AgentOwnIo.exit(entered);
    }
  }

  /** This thread may be reading what somebody sends just now. In there the name of each member stands as it is. */
  private Sent beingRead() {
    Arrival here = Arrivals.served(ServedRequest.object());
    return here != null && here.bringsFile() && here.holds(first.getBytes(StandardCharsets.UTF_8)) ? here : null;
  }

  /** What the program puts into {@code file} begins with {@code bytes}. When it is code, whoever sent the archive sent that as well. */
  void fills(String file, byte[] bytes, int from, int count) {
    if (isCode(file, bytes, from, count) && sender() instanceof SentFile sent) sent.unpacks(SentFile.place(new File(file)));
  }

  /**
   * The texts in the archives that {@code body} is, or that stand in there as files of a form, and in the archives in those. A
   * small archive can hold very much, or hold nothing and take long to read. So what is read and what comes out counts, and there
   * is room for as much more than the body as a message may have.
   */
  static List<String> texts(byte[] body) {
    var texts = new ArrayList<String>();
    int left = Arrival.MOST + body.length;
    ThreadMark entered = AgentOwnIo.enter();
    try {
      for (int at = 0; at < body.length && left > 0; at++) if (isArchive(body, at) && isContent(body, at)) left = addTexts(body, at, left, DEEPEST, texts);
    } finally {
      AgentOwnIo.exit(entered);
    }
    return texts;
  }

  /** @return how many bytes may still be read or unpacked */
  private static int addTexts(byte[] bytes, int from, int most, int depth, List<String> texts) {
    int left = most - OPENING;
    var packed = new ByteArrayInputStream(bytes, from, bytes.length - from);
    try (var archive = new ZipInputStream(packed)) {
      while (left > 0 && archive.getNextEntry() != null) {
        byte[] member = Packed.read(archive, left);
        left -= member.length;
        String text = Written.textIn(member);
        if (text != null) texts.add(text);
        else if (depth > 1 && isArchive(member, 0)) left = addTexts(member, 0, left, depth - 1, texts);
      }
    } catch (IOException | RuntimeException notAllOfItIsThere) {
      // What could be read so far has to do.
    }
    return left - (bytes.length - from - packed.available());
  }

  static boolean isArchive(byte[] bytes, int at) {
    return bytes.length - at > 4 && bytes[at] == 'P' && bytes[at + 1] == 'K' && bytes[at + 2] == 3 && bytes[at + 3] == 4;
  }

  /** Whether the body begins at {@code at}, or a part of a form after the empty line below its headers. */
  private static boolean isContent(byte[] body, int at) {
    return at == 0 || endsLine(body, at) && (endsLine(body, at - 1) || body[at - 2] == '\r' && endsLine(body, at - 2));
  }

  private static boolean endsLine(byte[] body, int at) {
    return at > 1 && body[at - 1] == '\n';
  }

  /** Whether a program may run it. Java also reads an archive that has something else in front, so its name counts, too. */
  private static boolean isCode(String file, byte[] bytes, int from, int count) {
    if (file.regionMatches(true, file.length() - 4, ".jar", 0, 4)) return true;
    int first = count < 4 ? 0 : ByteBuffer.wrap(bytes, from, 4).getInt();
    return CODE.contains(first) || first >>> 16 == WINDOWS_CODE;
  }

  /**
   * The directory of the application to which {@code file} belongs when that comes with the archive, or null when the program
   * had one there before. Then the archive only adds to it.
   */
  Path application(String file) {
    String path = file.replace('\\', '/');
    if (leadsElsewhere() || !path.endsWith('/' + name)) return null;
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

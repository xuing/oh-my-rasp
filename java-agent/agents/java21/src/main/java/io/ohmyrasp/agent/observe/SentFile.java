package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Written;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import io.ohmyrasp.agent.runtime.OwnRights;
import io.ohmyrasp.agent.util.ThreadMark;
import java.io.DataInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivilegedAction;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

/** A file that holds what somebody sent, as the message of the one who sent it. Its name was up to the program. */
final class SentFile extends Sent {
  /** How a file begins says which one it is. An archive begins with the time and the checksum of what is in it. */
  private static final int BEGINNING = 1 << 10;
  private static final int SMALLEST = 1 << 6;
  private static final int LARGEST_CLASS = 1 << 24;

  final Sent message;
  private final List<String> said;

  /** @param path what the client says by the file: where it lies, or how something in it is called */
  SentFile(Sent message, String path) {
    this(message, List.of(path));
  }

  /** @param said what is written in it */
  SentFile(Sent message, List<String> said) {
    this.message = message;
    this.said = said;
  }

  String path() {
    return said.get(0);
  }

  /** The file at {@code place}, the address of a file, if it was sent to this program lately, or null. */
  static SentFile at(String place) {
    File file;
    try {
      file = new File(new URI(place));
    } catch (URISyntaxException | IllegalArgumentException unusual) {
      file = new File(place.substring("file:".length()));
    }
    return at(file);
  }

  /** The same for one that came out of an archive that was sent, and for a directory in which a loader finds a class that did. */
  static SentFile at(File file) {
    return !Arrivals.any() ? null : OwnRights.run(new PrivilegedAction<SentFile>() {
      @Override
      public SentFile run() {
        Sent message = file.isFile() && file.length() >= SMALLEST && Settings.isNew(file) ? holding(beginningOf(file)) : null;
        if (message == null) message = Arrivals.unpacked(file);
        return message == null ? null : new SentFile(message, file.getPath());
      }
    });
  }

  private static Sent holding(byte[] beginning) {
    Sent message = Arrivals.holding(beginning);
    // Within a text, such as a document, a file is written like this.
    return message != null ? message : Arrivals.holding(Base64.getEncoder().encode(Arrays.copyOf(beginning, SMALLEST - SMALLEST % 3)));
  }

  /** Where the file is, whatever links lead there. */
  static String place(File file) {
    try {
      return file.getCanonicalPath();
    } catch (IOException | RuntimeException unusable) {
      return file.getAbsolutePath();
    }
  }

  /**
   * Whether a loader that looks in {@code directory} finds the class in {@code file}. It does so only where the class says
   * itself that it is. A program may unpack what its visitors send in the same directory where a server keeps its pages.
   */
  static boolean isClass(String directory, String file) {
    byte[] name = file.substring(directory.length() + 1, file.lastIndexOf('.')).replace(File.separatorChar, '/').getBytes(StandardCharsets.UTF_8);
    // So a class file writes a name: that it is a text, how long it is, and the text.
    String written = "\1" + (char) (name.length >> 8) + (char) (name.length & 0xFF) + new String(name, StandardCharsets.ISO_8859_1);
    ThreadMark entered = AgentOwnIo.enter();
    try {
      return Files.size(Path.of(file)) > LARGEST_CLASS || new String(Files.readAllBytes(Path.of(file)), StandardCharsets.ISO_8859_1).contains(written);
    } catch (IOException | RuntimeException unreadable) {
      return false;
    } finally {
      AgentOwnIo.exit(entered);
    }
  }

  private static byte[] beginningOf(File file) {
    byte[] beginning = new byte[(int) Math.min(BEGINNING, file.length())];
    ThreadMark entered = AgentOwnIo.enter();
    try (var in = new DataInputStream(new FileInputStream(file))) {
      in.readFully(beginning);
    } catch (IOException unreadable) {
      // Nobody sent a kilobyte of zeros.
    } finally {
      AgentOwnIo.exit(entered);
    }
    return beginning;
  }

  @Override
  Written read() {
    var written = new Written();
    for (String text : said) written.add("body", text);
    return written;
  }

  @Override
  void brings(Path directory) {
    message.brings(directory);
  }

  @Override
  void unpacks(String file) {
    message.unpacks(file);
  }

  @Override
  boolean brought(Path file) {
    return message.brought(file);
  }

  @Override
  public Caller caller() {
    return message.caller();
  }

  @Override
  public From from() {
    return message.from();
  }

  @Override
  public boolean isAnswered() {
    return message.isAnswered();
  }

  @Override
  public Cause cause() {
    return message.cause();
  }
}

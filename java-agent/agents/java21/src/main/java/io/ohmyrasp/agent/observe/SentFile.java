package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Written;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import io.ohmyrasp.agent.util.ThreadMark;
import java.io.DataInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.net.URISyntaxException;
import java.net.URL;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;

/** A file that holds what somebody sent, as the message of the one who sent it. Its name was up to the program. */
final class SentFile extends Sent {
  /** How a file begins says which one it is. An archive begins with the time and the checksum of what is in it. */
  private static final int BEGINNING = 1 << 10;
  private static final int SMALLEST = 1 << 6;

  final Sent message;
  final String path;

  /** @param path what the client says by the file: where it lies, or how something in it is called */
  SentFile(Sent message, String path) {
    this.message = message;
    this.path = path;
  }

  /** The file at {@code place} if it was sent to this program lately, or null. */
  static SentFile at(URL place) {
    if (!place.getProtocol().equals("file")) return null;
    File file;
    try {
      file = new File(place.toURI());
    } catch (URISyntaxException | IllegalArgumentException unusual) {
      file = new File(place.getPath());
    }
    return at(file);
  }

  static SentFile at(File file) {
    if (!Arrivals.any() || !file.isFile() || file.length() < SMALLEST || !Settings.isNew(file)) return null;
    byte[] beginning = beginningOf(file);
    Sent message = Arrivals.holding(beginning);
    // Within a text, such as a document, a file is written like this.
    if (message == null) message = Arrivals.holding(Base64.getEncoder().encode(Arrays.copyOf(beginning, SMALLEST - SMALLEST % 3)));
    return message == null ? null : new SentFile(message, file.getPath());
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
    written.add("body", path);
    return written;
  }

  @Override
  void brings(Path directory) {
    message.brings(directory);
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

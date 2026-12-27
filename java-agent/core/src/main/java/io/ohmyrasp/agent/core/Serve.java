package io.ohmyrasp.agent.core;

import java.util.List;

/**
 * Looks for the page that answers a path.
 *
 * @param path before anything was decoded or removed
 */
public record Serve(String path, By by) implements Operation {
  /** Who names the page. */
  public enum By {
    /** The client asks for it, and a login may look at the path before the program does. */
    CLIENT,
    /** The program hands the request on to another of its pages. No login looks at it again. */
    PROGRAM,
    /** The request has just arrived and says that a page of this server includes another one. */
    FORGED
  }

  @Override
  public List<String> texts() {
    return List.of(path);
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    String written = path.substring(part.from(), part.to());
    if (WebPath.isAmbiguous(written)) return Choice.MISLEAD_CHECK;
    // Servers keep these directories from their clients. They do not keep them from the program.
    boolean names = part.to() > path.lastIndexOf('/') + 1;
    return by == By.PROGRAM && names && Places.isHiddenFromClients('/' + WebPath.decode(written)) ? Choice.MISLEAD_CHECK : null;
  }

  /** Whoever asks for an ordinary page misleads nobody. */
  @Override
  public boolean isHarmless(Request request) {
    return !isKnownAttack() && decidedBy(0, new Part(Author.OUTSIDE, 0, path.length(), null, null)) == null;
  }

  /** Only a server that is in the middle of an include says so. */
  @Override
  public boolean isKnownAttack() {
    return by == By.FORGED;
  }
}

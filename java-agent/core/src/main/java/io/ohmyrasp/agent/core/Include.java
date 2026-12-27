package io.ohmyrasp.agent.core;

import java.util.List;

/**
 * Opens something because a document refers to it: an external entity, a type definition, an attachment, an import.
 *
 * @param location where the reference leads
 * @param base where the document itself is, or null when it came without a place
 * @param definition whether it is the document's type definition. Ordinary documents name theirs by its public address.
 */
public record Include(String location, String base, boolean definition) implements Operation {

  @Override
  public List<String> texts() {
    return List.of(location);
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    if (isBeside()) return null;
    boolean remote = Address.isRemote(location);
    if (!(remote ? Address.choosesHost(location, part) : Places.choosesFile(location, part))) return null;
    // A document of the program itself may refer to what the program hides from its clients.
    if (!remote && (part.author() == Author.CONTENT ? Places.isMachines(location) : Places.isPrivate(location))) return Choice.READ_PRIVATE;
    if (definition && remote && Address.isOrdinary(location) && !Address.isInside(Address.host(location))) return null;
    // Only the program knows what is in its archives. It keeps copies there of what documents call by a public name.
    int archive = location.lastIndexOf("!/");
    if (archive != -1 && !remote && (part.known() == null || part.from() > archive)) return null;
    return Choice.READ_ELSEWHERE;
  }

  /** Whether the reference stays beside the document, as the parts of a document do that was split into files. */
  private boolean isBeside() {
    if (base == null) return false;
    String from = plain(base);
    String to = plain(location);
    int end = Math.max(from.lastIndexOf('/'), from.lastIndexOf('\\')) + 1;
    return end > 0 && to.startsWith(from.substring(0, end)) && !Places.climbs(to.substring(end));
  }

  /** One part of a program writes {@code file:///srv/a.xml}, and another {@code file:/srv/a.xml}. */
  private static String plain(String location) {
    return location.startsWith("file:///") && !location.startsWith("/", 8) ? "file:" + location.substring(7) : location;
  }
}

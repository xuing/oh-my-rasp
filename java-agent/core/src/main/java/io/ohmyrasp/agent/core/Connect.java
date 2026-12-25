package io.ohmyrasp.agent.core;

import java.util.List;

/**
 * Opens a URL.
 *
 * @param address the address its host resolved to, or the host that a server there sent the program on to, or null while
 *     neither is known
 * @param redirected whether {@code address} is where a server sent the program on to
 */
public record Connect(String url, String address, boolean redirected) implements Operation {

  public Connect(String url, String address) {
    this(url, address, false);
  }

  @Override
  public List<String> texts() {
    return List.of(url);
  }

  @Override
  public Choice whole() {
    return Choice.CONNECT_INSIDE;
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    if (Address.choosesProtocol(url, part)) return Choice.CONNECT_INSIDE;
    if (!Address.choosesHost(url, part)) return null;
    String destination = Address.destination(url, address);
    // A program that goes where the request was sent to calls itself.
    if (part.isReturnAddress() && !Address.isHosters(destination)) return null;
    if (Address.isInside(Address.host(url)) || Address.isInside(destination)) return Choice.CONNECT_INSIDE;
    return Address.isPrivate(destination) ? Choice.CONNECT_PRIVATE : null;
  }

  /**
   * Whether the author of the part decides what is asked there, and not only where the program goes. The machines of hosters
   * answer only one kind of question.
   */
  boolean isAsked(Part part) {
    return Address.choosesProtocol(url, part) || Address.isHosters(Address.destination(url, address)) || Address.isMoreThanHost(url, part);
  }

  /** Whether the URL gives the place a name, so that the owner of the name says where it leads. */
  boolean isByName() {
    return !redirected && !Address.isNumeric(Address.host(url));
  }

  @Override
  public boolean isKept() {
    return true;
  }

  @Override
  public boolean isKnownAttack() {
    return KnownAttack.isCallback(Address.host(url));
  }

  /** Outside a request nobody can send the program to a place that its client could not reach. */
  @Override
  public boolean isHarmless(Request request) {
    return request == null && !isKnownAttack();
  }
}

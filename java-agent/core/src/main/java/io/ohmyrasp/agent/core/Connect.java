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
    if (Address.choosesProtocol(url, part)) {
      // Nobody connects to a file.
      if (part.author() != Author.OUTSIDE || !Address.isFile(url)) return Choice.CONNECT_INSIDE;
      return new UseFile(url, UseFile.Use.READ, UseFile.Kept.NOT_KNOWN).decidedBy(index, part);
    }
    // A program that goes where the request was sent to calls itself.
    boolean isOwn = part.isReturnAddress() && !Address.isHosters(Address.destination(url, address));
    return isOwn || !Address.choosesHost(url, part) ? null : leadsTo();
  }

  /** Every machine calls itself localhost. Somebody else who has that name in his text, and no more of the address, asked for nothing. */
  @Override
  public Choice decidedElsewhere(int index, Part part, boolean bringsFile) {
    return Address.isInside(url.substring(part.from(), part.to())) ? null : decidedBy(index, part);
  }

  @Override
  public boolean mayBeDecidedBy(Request request) {
    String host = Address.host(url);
    if (host.isEmpty()) return true;
    Glance words = request.glance(Glance.For.WORDS);
    boolean isOwnToo = Address.isExpected(url) && !Address.isHosters(Address.destination(url, address));
    return isOwnToo ? words.mayChoose(host) : words.mayName(host);
  }

  @Override
  public boolean showsAtAGlance() {
    return true;
  }

  /** What it means to have the program go there, or null when everybody can, and while nobody knows where that is. */
  private Choice leadsTo() {
    String destination = Address.destination(url, address);
    if (Address.isInside(Address.host(url)) || Address.isInside(destination)) return Choice.CONNECT_INSIDE;
    return Address.isPrivate(destination) ? Choice.CONNECT_PRIVATE : null;
  }

  /**
   * Whether it leads to a file or to a machine that not everybody can reach. Nobody knows that of a name before somebody looked
   * it up, and its owner may have it lead there tomorrow.
   */
  public boolean isGuarded() {
    return Address.host(url).isEmpty() || leadsTo() != null;
  }

  /**
   * Whether the author of the part decides what is asked there, and not only where the program goes. The machines of hosters
   * answer only one kind of question. Whoever names a server of his own that sends the program on decides everything.
   */
  @Override
  public boolean isAsked(Part part) {
    String host = Address.host(url);
    return redirected && !Address.isInside(host) && !Address.isPrivate(host) || Address.choosesProtocol(url, part) || Address.isHosters(Address.destination(url, address)) || Address.hasPath(url, part);
  }

  @Override
  public boolean mayBePicked(int index, String text, Part part) {
    return Operation.super.mayBePicked(index, text, part) && !Address.isAboutAnother(url, part);
  }

  /** What is asked there, from the first slash on, without the question. It is empty for the page that a server begins with. */
  public String page() {
    String[] steps = url.split("\\?", 2)[0].split("/", 4);
    return steps.length == 4 ? steps[3] : "";
  }

  /** Whether the author of the part wrote a whole address. People name a server without one when they set up a product. */
  boolean isWritten(Part part) {
    return isAsked(part) || Address.isMoreThanHost(url, part);
  }

  /**
   * Whether the client could as well have called there directly, and the program does it the way that everybody does. One
   * service of a machine tells another where it is. Somebody in the same network reaches the program where it got the request.
   */
  boolean isOpenTo(Request request, Part part) {
    if (request == null || redirected || Address.choosesProtocol(url, part) || Address.isHosters(Address.destination(url, address))) return false;
    return request.from() == Request.From.SEEMS_HERE
        || request.from() != Request.From.FAR && request.port() != 0 && request.port() == Address.port(url);
  }

  /** A connection to the same place, whatever is said there. A file is a place of its own. */
  public Connect place() {
    String host = Address.host(url);
    return new Connect(host.isEmpty() ? url : "tcp://" + Address.plain(host) + ':' + Address.port(url), null, false);
  }

  /** Whether the URL gives the place a name, so that the owner of the name says where it leads. */
  boolean isByName() {
    return !redirected && !Address.isNumeric(Address.host(url));
  }

  @Override
  public boolean isKept() {
    return true;
  }

  /** One client tells us the address before it connects, and another does not. They go to the same place. */
  @Override
  public Object shape() {
    return redirected ? this : url;
  }

  @Override
  public boolean isKnownAttack() {
    return KnownAttack.namesCallback(Address.host(url));
  }

  /** Outside a request nobody can send the program to a place that its client could not reach. */
  @Override
  public boolean isHarmless(Request request) {
    return request == null && !isKnownAttack();
  }
}

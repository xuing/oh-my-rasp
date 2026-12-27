package io.ohmyrasp.agent.core;

import java.util.Locale;
import java.util.Set;

/** What the client sent with the request being served, and what is known about the client. */
public interface Request {

  /**
   * Every text in it, each in every form the program may have decoded it to. The most telling place comes first. Every
   * operation asks for it, so it should be made only once.
   */
  Index index();

  /** The same, only looked at in passing. */
  default Glance glance(Glance.For sought) {
    return index().glance(sought);
  }

  /** The program may have to look that up, so the judgement asks only when something depends on it. */
  Caller caller();

  From from();

  /** Whether the program has answered it already. What still happens because of it was kept, as settings are. */
  default boolean isAnswered() {
    return false;
  }

  /** Whether the client sent more text than was kept of it. */
  default boolean isCut() {
    return false;
  }

  /** Whether a file may have come with it. */
  default boolean bringsFile() {
    return true;
  }

  /** The port of this machine at which the program got it, or 0 when that is not known. */
  default int port() {
    return 0;
  }

  /** Whose page made the client send it, as far as the client says. */
  default Cause cause() {
    return Cause.NOT_KNOWN;
  }

  /** @param place where the text was, such as {@code parameter id} or {@code header referer} */
  record Input(String place, String text) {
    private static final Set<String> RETURN_ADDRESSES = Set.of("host", ":authority", "origin", "referer", "forwarded", "x-forwarded-for",
        "x-forwarded-host", "x-forwarded-server", "x-real-ip", "x-original-host", "x-original-url");
    private static final Set<String> FROM_LINKS = Set.of("path", "query", "name", "form");
    /** The place of a text in something that is neither a request for a page nor written in a language we know. */
    static final String MESSAGE = "message";
    static final int HEAVIEST = 2;

    /**
     * Whether the text stood where every request names the server it was sent to, the page it came from, or its own address.
     * The client did not choose a place for the program by saying so.
     */
    public boolean isReturnAddress() {
      return isReturnAddress(place);
    }

    /** Whether it was found among bytes that mean something else, so that we can only guess where it begins and ends. */
    boolean isMessage() {
      return MESSAGE.equals(place);
    }

    /** Whether somebody may have typed it. Programs fill in the headers, except for the login. */
    boolean isFilledIn() {
      return place != null && (!place.startsWith("header ") || place.equalsIgnoreCase("header authorization"));
    }

    /** How much it tells about the client. Every request has an address, and every page is asked for by one. */
    int weight() {
      return isReturnAddress() ? 0 : "path".equals(place) ? 1 : HEAVIEST;
    }

    /**
     * Whether another site can make a browser send it. A link and a form can say what is in the address and in a form, and
     * nothing else: no header, no cookie, no document.
     */
    static boolean isFromLink(String place) {
      return place != null && (place.startsWith("parameter ") || FROM_LINKS.contains(place));
    }

    static boolean isReturnAddress(String place) {
      return place != null && place.startsWith("header ") && isOfReturn(place.substring(7));
    }

    /** Whether every request says in this header to whom it was sent, or from where it came. */
    static boolean isOfReturn(String header) {
      return RETURN_ADDRESSES.contains(header.toLowerCase(Locale.ROOT));
    }
  }

  /** What the program's own login says about the client. */
  enum Caller {
    /** It let the client in. */
    LET_IN,
    /** It is there, and the client did not pass it. */
    STRANGER,
    /** We cannot read this program's login, or it has none. */
    NOT_KNOWN,
    /**
     * The client is no person with a browser. It is a program in the same network that speaks this server's own protocol,
     * such as a client of a database or another member of a cluster. The two were made for each other.
     */
    PEER
  }

  enum From {
    /** This machine, for certain. The client can reach everything here without our help. */
    HERE,
    /** This machine, as far as we can see. A server in front of this one may hide that it asks for others. */
    SEEMS_HERE,
    /** The same private network, or a server in front of this one that does not say for whom it asks. */
    NEAR,
    /** Anywhere else. */
    FAR
  }

  /**
   * Whose page made the browser send it. When it was one of this site, the person who sees the answer asked for it there. When
   * it was one of another site, he may not even know. It is not known when he typed the address or opened a link in a mail,
   * when the browser does not say, and when it is no browser.
   */
  enum Cause { THIS_SITE, ANOTHER_SITE, NOT_KNOWN }

  /** A request whose facts are all known. */
  record Known(Index index, Caller caller, From from, boolean isAnswered, boolean isCut, int port, Cause cause) implements Request {}
}

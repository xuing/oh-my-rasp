package io.ohmyrasp.agent.core;

import java.util.List;
import java.util.Locale;
import java.util.Set;

/** What the client sent with the request being served, and what is known about the client. */
public interface Request {

  /**
   * Every text in it, each in every form the program may have decoded it to. The most telling place comes first. Every
   * operation asks for it, so it should be made only once.
   */
  Index index();

  Caller caller();

  From from();

  /**
   * Whether the client is a part of the same product. Two programs on one machine that speak a language of their own with each
   * other are.
   */
  default boolean isFromPart() {
    return caller() == Caller.PEER && from() == From.HERE;
  }

  /** Whether the program has answered it already. What still happens because of it was kept, as settings are. */
  default boolean isAnswered() {
    return false;
  }

  /** Whether the client sent more text than was kept of it. */
  default boolean isCut() {
    return false;
  }

  /** The port of this machine at which the program got it, or 0 when that is not known. */
  default int port() {
    return 0;
  }

  /** @param place where the text was, such as {@code parameter id} or {@code header referer} */
  record Input(String place, String text) {
    private static final Set<String> RETURN_ADDRESSES = Set.of("host", ":authority", "origin", "referer", "forwarded", "x-forwarded-for",
        "x-forwarded-host", "x-forwarded-server", "x-real-ip", "x-original-host", "x-original-url");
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

    /** How much it tells about the client. Every request has an address, and every page is asked for by one. */
    int weight() {
      return isReturnAddress() ? 0 : "path".equals(place) ? 1 : HEAVIEST;
    }

    static boolean isReturnAddress(String place) {
      return place != null && place.startsWith("header ") && RETURN_ADDRESSES.contains(place.substring(7).toLowerCase(Locale.ROOT));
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

  /** A request whose facts are all known. */
  record Known(Index index, Caller caller, From from, boolean isAnswered, boolean isCut, int port) implements Request {
    public Known(List<Input> inputs, Caller caller, From from) {
      this(new Index(inputs), caller, from, false, false, 0);
    }
  }
}

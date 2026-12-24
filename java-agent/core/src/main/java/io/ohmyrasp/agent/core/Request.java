package io.ohmyrasp.agent.core;

import java.util.List;
import java.util.Locale;
import java.util.Set;

/** What the client sent with the request being served, and what is known about the client. */
public interface Request {

  /** Every text in it, each in every form the program may have decoded it to. */
  List<Input> inputs();

  /** Whether a path in it climbs out of its directory. Every file that is read asks this. */
  default boolean climbs() {
    for (Input input : inputs()) if (Places.climbs(input.text())) return true;
    return false;
  }

  Caller caller();

  /** Whether the client is outside the private network that this server is in. */
  boolean isDistant();

  /** @param place where the text was, such as {@code parameter id} or {@code header referer} */
  record Input(String place, String text) {
    private static final Set<String> RETURN_ADDRESSES = Set.of("host", ":authority", "origin", "referer", "forwarded", "x-forwarded-for",
        "x-forwarded-host", "x-forwarded-server", "x-real-ip", "x-original-host", "x-original-url");

    /**
     * Whether the text stood where every request names the server it was sent to, the page it came from, or its own address.
     * The client did not choose a place for the program by saying so.
     */
    public boolean isReturnAddress() {
      return isReturnAddress(place);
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
    /** There is none. The program sent the request to itself. */
    ITSELF
  }

  /** A request whose facts are all known. */
  record Known(List<Input> inputs, Caller caller, boolean isDistant) implements Request {}
}

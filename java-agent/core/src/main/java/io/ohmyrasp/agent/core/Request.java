package io.ohmyrasp.agent.core;

import java.util.List;
import java.util.Locale;
import java.util.Set;

/** What the client sent with the request being served, and what is known about the client. */
public interface Request {

  /** Every text in it, each in every form the program may have decoded it to. The most telling place comes first. */
  List<Input> inputs();

  /** The same, ready to be searched. Every operation asks for it, so it should be made only once. */
  default Index index() {
    return new Index(inputs());
  }

  Caller caller();

  From from();

  /** Whether the program has answered it already. What still happens because of it was kept, as settings are. */
  default boolean isAnswered() {
    return false;
  }

  /** The port of this machine at which the program got it, or 0 when that is not known. */
  default int port() {
    return 0;
  }

  /** @param place where the text was, such as {@code parameter id} or {@code header referer} */
  record Input(String place, String text) implements Comparable<Input> {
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

    /** A client can send many texts with the same hash. A set of them stays quick only when they have an order. */
    @Override
    public int compareTo(Input other) {
      int order = text.compareTo(other.text);
      return order != 0 ? order : place.compareTo(other.place);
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
    /** The same private network. A server in front of this one looks like that too when it does not say for whom it asks. */
    NEAR,
    /** Anywhere else. */
    FAR
  }

  /** A request whose facts are all known. */
  record Known(List<Input> inputs, Caller caller, From from, boolean isAnswered, int port, Index index) implements Request {
    public Known(List<Input> inputs, Caller caller, From from) {
      this(inputs, caller, from, false, 0);
    }

    public Known(List<Input> inputs, Caller caller, From from, boolean isAnswered, int port) {
      this(inputs, caller, from, isAnswered, port, new Index(inputs));
    }
  }
}

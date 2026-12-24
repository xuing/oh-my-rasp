package io.ohmyrasp.agent.core;

import java.util.List;

/** What the client sent with the request being served, and what is known about the client. */
public interface Request {

  /** Every text in it, each in every form the program may have decoded it to. */
  List<Input> inputs();

  Caller caller();

  /** Whether the client is outside the private network that this server is in. */
  boolean isDistant();

  /** @param place where the text was, such as {@code query id} or {@code body $.user.name} */
  record Input(String place, String text) {}

  /** What the program's own login says about the client. */
  enum Caller {
    /** It let the client in. */
    LET_IN,
    /** It is there, and the client did not pass it. */
    STRANGER,
    /** We cannot read this program's login, or it has none. */
    NOT_KNOWN
  }

  /** A request whose facts are all known. */
  record Known(List<Input> inputs, Caller caller, boolean isDistant) implements Request {}
}

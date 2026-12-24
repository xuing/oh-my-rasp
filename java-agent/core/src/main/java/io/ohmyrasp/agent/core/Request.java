package io.ohmyrasp.agent.core;

import java.util.List;

/**
 * What the client sent with the request being served.
 *
 * @param inputs every text in it, each in every form the program may have decoded it to
 * @param user who the program says is logged in, or null
 */
public record Request(List<Input> inputs, String user) {

  /** @param place where the text was, such as {@code query id} or {@code body $.user.name} */
  public record Input(String place, String text) {}
}

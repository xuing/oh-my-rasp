package io.ohmyrasp.agent.fake;

import io.ohmyrasp.agent.hook.OhMyRaspHooks;

/** The answer to a {@link FakeRequest}. */
public final class FakeResponse {
  private final String type;
  /** Where the client was sent, or null. */
  public String redirectedTo;

  public FakeResponse(String type) {
    this.type = type;
  }

  public void write(String text) {
    OhMyRaspHooks.observeResponseString(text, 0, text.length());
  }

  public String getContentType() { return type; }
  public void sendRedirect(String location) { redirectedTo = location; }
}

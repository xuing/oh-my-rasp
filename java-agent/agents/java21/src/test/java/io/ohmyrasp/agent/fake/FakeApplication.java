package io.ohmyrasp.agent.fake;

import java.nio.file.Path;

/** What a server tells its programs about themselves. */
public record FakeApplication(Path root) {

  public String getRealPath(String path) {
    return root == null ? null : root.toString();
  }
}

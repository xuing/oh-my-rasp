package org.pac4j.core.profile;

import java.util.LinkedHashMap;
import java.util.Map;

/** Stands for the class of pac4j that finds in a request and its session whom it let in. */
public final class ProfileManager {
  private final Map<String, Object> kept;

  /** @param kept the profiles, each under the name of the way in which somebody proved who he is */
  public ProfileManager(Map<String, Object> kept) {
    this.kept = kept;
  }

  public int count() {
    return retrieveAll(true).size();
  }

  private LinkedHashMap<String, Object> retrieveAll(boolean readFromSession) {
    return new LinkedHashMap<>(kept);
  }
}

package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Request.Input;
import java.util.List;

/** Takes what somebody sent, text by text. */
public interface Taker {
  /** @param place where the text was, such as {@code parameter id} or {@code header referer} */
  void add(String place, String text);

  /** Whether it finds the values in a document by itself. */
  default boolean looksInside() {
    return false;
  }

  /** Whether a text from there tells it anything. */
  default boolean takes(String place) {
    return true;
  }

  /** Each step of a path may be a value of its own, as the number in {@code /user/7}. */
  default void addPath(String path) {
    add("path", path);
  }

  default void addParameter(String name, List<String> values) {
    // Text without a name is a body that is neither a form nor a document with names in it.
    String place = name.isEmpty() ? "body" : "parameter " + name;
    add("name", name);
    for (String value : values) add(place, value);
  }

  default void addHeader(String name, String value) {
    if (value == null) return;
    if (name.equalsIgnoreCase("cookie")) {
      for (String cookie : value.split(";")) {
        int equals = cookie.indexOf('=');
        add("cookie " + cookie.substring(0, Math.max(0, equals)).trim(), cookie.substring(equals + 1).trim());
      }
      return;
    }
    add("header " + name, value);
    if (!name.equalsIgnoreCase("authorization")) return;
    String credentials = value.substring(value.indexOf(' ') + 1);
    add("header " + name, credentials);
    // They may be a name and a password.
    String login = Decoded.base64(credentials);
    if (login != null) for (String each : login.split(":", 2)) add("header " + name, each);
  }

  /** Adds a text that was found among bytes that mean something else. */
  default void addMessage(String text) {
    add(Input.MESSAGE, text);
  }
}

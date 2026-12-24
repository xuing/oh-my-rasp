package io.ohmyrasp.core;

import java.util.List;

/**
 * Something a Java program is about to do to the world outside its own memory. The list is short and closed, because the
 * platform offers no other ways.
 */
public sealed interface Operation {

  /** Starts a program. */
  record Start(List<String> argv) implements Operation {}

  /** Sends text to something that parses it as a query: a database, a directory, a document. */
  record Query(String text, Language language) implements Operation {}

  /** Uses a file. {@code path} is what the program passed, before anything normalised it. */
  record File(String path, Use use) implements Operation {}

  /** Opens a URL. {@code address} is the address its host resolved to, or null while that is not known. */
  record Connect(String url, String address) implements Operation {}

  /** Evaluates text as an expression, a template or a program. */
  record Evaluate(String text, Language language) implements Operation {}

  /** Loads code, or an object that brings its own code, from a location. */
  record Load(String from) implements Operation {}

  /** Creates an object of a type that data named. */
  record Create(String type) implements Operation {}

  /** Sets a property that data named by its path. */
  record Assign(String path) implements Operation {}

  enum Use { READ, LIST, WRITE, DELETE }
}

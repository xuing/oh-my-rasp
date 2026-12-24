package io.ohmyrasp.agent.core;

import java.util.List;

/** Sends text to something that parses it as a query: a database, a directory, a document. */
public record Query(String text, Language language) implements Operation {

  @Override
  public List<String> texts() {
    return List.of(text);
  }

  @Override
  public Choice whole() {
    return Choice.QUERY_GRAMMAR;
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    return Tokens.of(text, language).fillsInValues(part) ? null : Choice.QUERY_GRAMMAR;
  }

  @Override
  public boolean isRare() {
    return false;
  }
}

package io.ohmyrasp.agent.core;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * What a browser sends of a text that somebody typed into a field. The same text is in several places then, encoded in some of them and
 * with other fields around it, and the program may take it up from any of these. So a test that sends it alone says little.
 */
final class Typed {
  private Typed() {}

  /** Somebody far away who only looks for something, and sends no file. */
  record Search(Index index, Request.Caller caller) implements Request {
    @Override
    public From from() {
      return From.FAR;
    }

    @Override
    public boolean bringsFile() {
      return false;
    }
  }

  /** Somebody looks for {@code texts}, one after the other, each on a page on which he has looked for it before. */
  static Index search(String... texts) {
    var written = new Written();
    for (String text : texts) {
      String fields = field("q", text) + "&page=2";
      written.addParameter("q", List.of(text));
      written.addParameter("page", List.of("2"));
      written.addPath("/search");
      written.add("query", fields);
      written.addHeader("referer", "http://shop/search?" + fields);
    }
    return written.all();
  }

  /** Somebody fills in a form that has a field for each of {@code texts}. */
  static Index form(List<String> texts) {
    var written = new Written();
    var fields = new StringBuilder();
    for (int i = 0; i < texts.size(); i++) {
      written.addParameter("note" + i, List.of(texts.get(i)));
      fields.append(i == 0 ? "" : "&").append(field("note" + i, texts.get(i)));
    }
    written.addPath("/notes");
    written.add("form", fields.toString());
    return written.all();
  }

  private static String field(String name, String text) {
    return name + '=' + URLEncoder.encode(text, StandardCharsets.UTF_8);
  }
}

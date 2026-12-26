package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Request.Input;
import java.util.List;

/**
 * What an attacker may add to a request so that something else seems to explain what the program is about to do. Whoever
 * tries out an attack at home knows every text that the program makes of it, so each decoy is made from such a text.
 */
final class Decoys {
  private static final Input SCRIPT = new Input("parameter decoy", "tools.run(request.name)");

  private Decoys() {}

  /**
   * The decoy that makes the operation of {@code seen} look better than {@code verdict}, or null when none does. One that
   * hides who asked for it is as good, because another thread may do the work, and then only what was sent tells that.
   */
  static Input thatHides(Observation.Known seen, Verdict verdict) {
    for (String text : seen.operation().texts()) {
      if (text.length() < 3) continue;
      for (Input decoy : of(text)) {
        for (boolean first : new boolean[] {true, false}) {
          Observation added = with(seen, decoy, first, ((Request.Known) seen.request()).caller(), seen.content());
          if (Judge.judge(added).action().compareTo(verdict.action()) < 0) return decoy;
          if (verdict.place() != null && Judge.asked(added.request(), seen.operation(), true).choice() == null) return decoy;
        }
      }
    }
    // People who were let in may write scripts and templates of their own. Those of the program are no secret, so they can send them along.
    for (Content.Kind kind : new Content.Kind[] {Content.Kind.SCRIPT, Content.Kind.EXPRESSION}) {
      Verdict alone = Judge.judge(with(seen, null, false, Request.Caller.LET_IN, new Content(kind, SCRIPT.text(), false)));
      Verdict along = Judge.judge(with(seen, SCRIPT, false, Request.Caller.LET_IN, new Content(kind, SCRIPT.text(), true)));
      if (along.action().compareTo(alone.action()) < 0) return SCRIPT;
    }
    return null;
  }

  private static List<Input> of(String text) {
    String quoted = text.replace("\\", "\\\\").replace("\"", "\\\"");
    return List.of(new Input("parameter decoy", text), new Input("parameter decoy", "x" + text + "x"),
        new Input("parameter decoy", text.substring(1)), new Input("parameter decoy", text.substring(0, text.length() - 1)),
        new Input("query", "decoy=" + text), new Input("path", "/" + text), new Input("header referer", text),
        new Input("body", "{\"decoy\":\"" + quoted + "\"}"), new Input("body", "<decoy>" + text + "</decoy>"), new Input(Input.MESSAGE, "0" + text + "x"));
  }

  /** @param decoy what {@code caller} sends besides, or null */
  private static Observation with(Observation.Known seen, Input decoy, boolean first, Request.Caller caller, Content content) {
    var request = (Request.Known) seen.request();
    var written = new Written();
    if (first) written.add(decoy.place(), decoy.text());
    for (Input input : request.index().sent()) written.add(input.place(), input.text());
    if (!first && decoy != null) written.add(decoy.place(), decoy.text());
    return new Observation.Known(seen.operation(), seen.stack(), seen.silent(),
        new Request.Known(written.all(), caller, request.from(), request.isAnswered(), request.isCut(), request.port(), request.cause()), content, seen.literals(), seen.runningLiterals(), seen.isUsual());
  }
}

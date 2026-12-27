package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Glance;
import io.ohmyrasp.agent.core.Markup;
import io.ohmyrasp.agent.core.Show;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import io.ohmyrasp.agent.model.RequestContext;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * What the program writes for the client whose request this thread serves, read as a browser reads it. That is only done
 * when the client sent something that a browser may run.
 */
public final class Page {
  /** In answers of these types a browser runs what it finds. */
  private static final Set<String> TYPES = Set.of("text/html", "application/xhtml+xml", "image/svg+xml");
  /** The value of an attribute. */
  private static final Pattern VALUE = Pattern.compile("\"[^\"]*+\"|'[^']*+'");
  /** A number, or a text that is neither code nor an address elsewhere, whatever becomes of it. */
  private static final Pattern PLAIN = Pattern.compile("\\d++|\"(?:[^\\x00-\\x1f\"'`\\\\<>(){}\\[\\]:;&%$/]|/(?!/))*+\"|'(?:[^\\x00-\\x1f\"'`\\\\<>(){}\\[\\]:;&%$/]|/(?!/))*+'");

  private final Object response;
  /** Null when nobody has to look at what comes next. */
  private Markup reader;
  /** The first letter that says something. */
  private char first;
  /** Whether a browser shows this, or null as long as that did not matter. */
  private Boolean isShown;
  /** What was looked at. */
  private final Set<String> known = new HashSet<>();

  /** @param response the answer, of which nothing has been written yet */
  public Page(Object response) {
    this.response = response;
    String type = type();
    if (!type.isEmpty() && !TYPES.contains(type)) return;
    RequestContext request = OhMyRaspHooks.currentRequest();
    // The program may ask for the fields of a form when half of the page is written.
    Sent sent = Inputs.of(request);
    if (Sent.isForm(request.headerValue("content-type")) || sent.glance(Glance.For.SCRIPTS).mayRun() && sent.index().mayRun()) reader = new Markup(this::judge);
  }

  public boolean isOver() {
    return reader == null;
  }

  /** @param piece what the program writes next */
  public void read(String piece) {
    for (int at = 0; first == 0 && at < piece.length(); at++) if (piece.charAt(at) > ' ') first = piece.charAt(at);
    if (reader != null) reader.read(piece);
  }

  private void judge(Show place) {
    if (reader == null || !Inputs.of(OhMyRaspHooks.currentRequest()).index().mayShare(place.text())) return;
    // A page may do the same for each of a thousand things. Whoever writes one more of those does what the page does.
    if (!known.add(shape(place))) return;
    if (isShown == null) isShown = isShown();
    // Whoever hears of one place in a page looks at the others himself.
    if (!isShown || Operations.show(place)) reader = null;
  }

  /** The place without the values in it. */
  private static String shape(Show place) {
    return VALUE.matcher(place.text().substring(0, place.from())).replaceAll("") + ' ' + PLAIN.matcher(place.text().substring(place.from())).replaceAll("0");
  }

  /** Whether a browser shows this, and does not keep it as a file. Where no type is given it guesses by the first letter. */
  private boolean isShown() {
    String type = type();
    String kept = Ask.with(response, "getHeader", "Content-Disposition") instanceof String disposition ? disposition : "";
    return !kept.trim().toLowerCase(Locale.ROOT).startsWith("attachment") && (type.isEmpty() ? first == '<' : TYPES.contains(type));
  }

  private String type() {
    return Ask.text(response, "getContentType").split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
  }
}

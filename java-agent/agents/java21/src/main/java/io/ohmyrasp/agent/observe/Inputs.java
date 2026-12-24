package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Address;
import io.ohmyrasp.agent.core.Request;
import io.ohmyrasp.agent.hook.ServedRequest;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.http.ServletQueryParameters;
import io.ohmyrasp.agent.model.RequestContext;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** The request this thread serves, each fact worked out when somebody asks for it. */
final class Inputs implements Request {
  /** The last request this thread asked for. It changes only when more of the body or of an answer was read. */
  private static final ThreadLocal<Inputs> LAST = new ThreadLocal<>();
  /** What a program was sent is kept up to a limit. A text of this length that turns up again was sent. */
  private static final int LONG = 1024;

  private final RequestContext context;
  private final List<RequestContext> dispatches;
  /** The request as it came in. The program may have handed it on to other pages of its own, with another address and more parameters. */
  private final RequestContext arrival;
  private final RequestBodySnapshot body;
  private final int answers;
  private List<Input> inputs;
  private Boolean climbs;

  private Inputs(RequestContext context) {
    this.context = context;
    this.dispatches = ServedRequest.dispatchesOf(context);
    this.arrival = dispatches.get(dispatches.size() - 1);
    this.body = context.bodySnapshot();
    this.answers = Answers.size();
  }

  static Inputs of(RequestContext context) {
    Inputs last = LAST.get();
    if (last == null || last.context != context || last.body != context.bodySnapshot() || last.answers != Answers.size()) {
      LAST.set(last = new Inputs(context));
    }
    return last;
  }

  /** The request as it came in: the same object as long as it is served. */
  RequestContext arrival() {
    return arrival;
  }

  /** Whether the client sent a document that refers to others. */
  static boolean sentReferences(RequestContext context) {
    return context.active() && (of(context).brought("<!DOCTYPE") || of(context).brought("<!ENTITY") || of(context).brought("XInclude"));
  }

  /** Whether the client sent {@code text}, alone or inside something longer. */
  boolean brought(String text) {
    for (Input input : inputs()) if (input.text().contains(text) || input.text().length() >= LONG && text.contains(input.text())) return true;
    return false;
  }

  /** Whether the client named the server {@code host}, other than as the one it is talking to. */
  boolean named(String host) {
    for (Input input : inputs()) if (!input.isReturnAddress() && input.text().contains("://" + host)) return true;
    return false;
  }

  /** Everything a client can write in a request, each text in every form in which the program may take it up. The most telling place comes first. */
  @Override
  public List<Input> inputs() {
    if (inputs == null) {
      var written = new Written();
      Map<String, List<String>> own = addedByTheProgram();
      for (Map.Entry<String, List<String>> parameter : context.inputParameters().entrySet()) {
        List<String> values = parameter.getValue();
        List<String> added = own.get(parameter.getKey());
        if (added != null) {
          values = new ArrayList<>(values);
          values.removeAll(added);
          if (values.isEmpty()) continue;
        }
        written.addParameter(parameter.getKey(), values);
      }
      for (Map.Entry<String, String> header : arrival.headers().entrySet()) if (header.getKey().equalsIgnoreCase("cookie")) written.addHeader("cookie", header.getValue());
      written.addPath(asked("request_uri", arrival.uri()));
      written.add("query", asked("query_string", arrival.query()));
      for (Map.Entry<String, String> header : arrival.headers().entrySet()) if (!header.getKey().equalsIgnoreCase("cookie")) written.addHeader(header.getKey(), header.getValue());
      if (body == null || body.isText()) written.add("body", context.body());
      Answers.addTo(written, arrival);
      inputs = written.all();
    }
    return inputs;
  }

  @Override
  public boolean climbs() {
    if (climbs == null) climbs = Request.super.climbs();
    return climbs;
  }

  /** The program may write parameters of its own into the address of the page it hands the request on to. */
  private Map<String, List<String>> addedByTheProgram() {
    var added = new HashMap<String, List<String>>();
    for (RequestContext dispatch : dispatches) if (!dispatch.query().equals(arrival.query())) added.putAll(ServletQueryParameters.parse(dispatch.query()));
    if (dispatches.size() > 1 && attribute("servlet.include.query_string") instanceof String included) added.putAll(ServletQueryParameters.parse(included));
    for (Map.Entry<String, List<String>> sent : arrival.parameters().entrySet()) {
      List<String> same = added.get(sent.getKey());
      if (same != null) same.removeAll(sent.getValue());
    }
    return added;
  }

  /** What the client asked for, when another thread takes the request up again under an address that the program chose. */
  private String asked(String what, String known) {
    String type = arrival.dispatcherType();
    if (type == null || type.equals("REQUEST") || type.equals("INCLUDE")) return known;
    return attribute("servlet." + type.toLowerCase(Locale.ROOT) + '.' + what) instanceof String asked ? asked : known;
  }

  private static Object attribute(String name) {
    Object request = ServedRequest.object();
    Object value = Ask.with(request, "getAttribute", "jakarta." + name);
    return value != null ? value : Ask.with(request, "getAttribute", "javax." + name);
  }

  @Override
  public Caller caller() {
    Object request = ServedRequest.object();
    Caller caller = Login.caller(request);
    return caller != Caller.LET_IN && OwnConnections.brought(request) ? Caller.ITSELF : caller;
  }

  @Override
  public boolean isDistant() {
    if (!isNear(arrival.remoteAddr())) return true;
    // A server in front of this one says for whom it asks.
    for (Map.Entry<String, String> header : arrival.headers().entrySet()) {
      String name = header.getKey();
      if (!name.equalsIgnoreCase("X-Forwarded-For") && !name.equalsIgnoreCase("X-Real-IP") && !name.equalsIgnoreCase("Forwarded")) continue;
      for (String each : header.getValue().split("[,;]")) {
        String address = each.trim();
        if (address.regionMatches(true, 0, "for=", 0, 4)) address = address.substring(4);
        else if (address.indexOf('=') >= 0) continue;
        address = address.replace("\"", "");
        if (!address.startsWith("[") && address.indexOf(':') == address.lastIndexOf(':') && address.indexOf(':') > 0) {
          address = address.substring(0, address.indexOf(':'));
        }
        if (!address.isEmpty() && !isNear(address)) return true;
      }
    }
    return false;
  }

  private static boolean isNear(String address) {
    return address != null && (Address.isInside(address) || Address.isPrivate(address));
  }
}

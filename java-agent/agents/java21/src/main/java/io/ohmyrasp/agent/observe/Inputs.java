package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Address;
import io.ohmyrasp.agent.core.Request;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import io.ohmyrasp.agent.http.InputCorrelation;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.model.RequestContext;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** The request this thread serves, each fact worked out when somebody asks for it. */
final class Inputs implements Request {
  /** The last request this thread asked for. It changes only when more of the body was read. */
  private static final ThreadLocal<Inputs> LAST = new ThreadLocal<>();

  private final RequestContext context;
  private final RequestBodySnapshot body;
  private List<Input> inputs;

  private Inputs(RequestContext context) {
    this.context = context;
    this.body = context.bodySnapshot();
  }

  static Inputs of(RequestContext context) {
    Inputs last = LAST.get();
    if (last == null || last.context != context || last.body != context.bodySnapshot()) LAST.set(last = new Inputs(context));
    return last;
  }

  /** Whether the client sent a document that refers to others. */
  static boolean sentReferences(RequestContext context) {
    return context.active() && (of(context).brought("<!DOCTYPE") || of(context).brought("<!ENTITY") || of(context).brought("XInclude"));
  }

  /** Whether the client sent {@code text}, alone or inside something longer. */
  boolean brought(String text) {
    for (Input input : inputs()) if (input.text().contains(text)) return true;
    return false;
  }

  /** Everything a client can write in a request, each text in every form the program may have decoded it to. */
  @Override
  public List<Input> inputs() {
    if (inputs == null) {
      var found = new ArrayList<Input>();
      add(found, "path", context.uri());
      add(found, "query", context.query());
      for (Map.Entry<String, List<String>> parameter : context.inputParameters().entrySet()) {
        add(found, "name", parameter.getKey());
        for (String value : parameter.getValue()) add(found, "parameter " + parameter.getKey(), value);
      }
      for (Map.Entry<String, String> header : context.headers().entrySet()) add(found, "header " + header.getKey(), header.getValue());
      add(found, "body", context.body());
      inputs = found;
    }
    return inputs;
  }

  private static void add(List<Input> inputs, String place, String text) {
    if (text == null || text.length() < 2) return;
    for (String form : InputCorrelation.representations(text)) inputs.add(new Input(place, form));
  }

  @Override
  public Caller caller() {
    return Login.caller(OhMyRaspHooks.currentServletRequest());
  }

  @Override
  public boolean isDistant() {
    if (!isNear(context.remoteAddr())) return true;
    // A server in front of this one says for whom it asks.
    for (Map.Entry<String, String> header : context.headers().entrySet()) {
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

package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.hook.ServedRequest;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.http.ServletQueryParameters;
import io.ohmyrasp.agent.model.RequestContext;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** The request this thread serves, each fact worked out when somebody asks for it. */
final class Inputs extends Sent {
  /** The last request this thread asked for. It changes only when more of the body or of an answer was read. */
  private static final ThreadLocal<Inputs> LAST = new ThreadLocal<>();

  private final RequestContext context;
  private final List<RequestContext> dispatches;
  /** The request as it came in. The program may have handed it on to other pages of its own, with another address and more parameters. */
  private final RequestContext arrival;
  private final RequestBodySnapshot body;
  private final int answers;
  private List<Input> inputs;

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

  /** Everything a client can write in a request, each text in every form in which the program may take it up. The most telling place comes first. */
  @Override
  public List<Input> inputs() {
    if (inputs == null) {
      var written = new Written();
      written.addRequest(sentParameters(), arrival.headers().entrySet(), asked("request_uri", arrival.uri()), asked("query_string", arrival.query()),
          body == null || body.isText() ? context.body() : "");
      Answers.addTo(written, arrival);
      inputs = written.all();
    }
    return inputs;
  }

  private Map<String, List<String>> sentParameters() {
    Map<String, List<String>> own = addedByTheProgram();
    if (own.isEmpty()) return context.inputParameters();
    var sent = new LinkedHashMap<String, List<String>>();
    for (Map.Entry<String, List<String>> parameter : context.inputParameters().entrySet()) {
      var values = new ArrayList<>(parameter.getValue());
      values.removeAll(own.getOrDefault(parameter.getKey(), List.of()));
      if (!values.isEmpty()) sent.put(parameter.getKey(), values);
    }
    return sent;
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
    return isDistant(arrival.remoteAddr(), arrival.headers().entrySet());
  }
}

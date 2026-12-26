package io.ohmyrasp.agent.fake;

import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Consumer;

/**
 * A request as a servlet container hands it out, which the agent reads by reflection. Each test says only what matters to
 * it. Where the agent adds its calls to the methods of a real one, this calls the agent itself.
 */
public class FakeRequest {
  private final String method;
  private final String path;
  private final String query;
  private final Map<String, String[]> parameters = new LinkedHashMap<>();
  private final Map<String, List<String>> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
  private final Map<String, Object> attributes = new HashMap<>();
  private byte[] body = {};
  private java.io.InputStream stream;
  private String type = "REQUEST";
  private String address = "192.0.2.1";
  private int port = 1;
  private int ownPort;
  private boolean later;
  private Object user;
  private Object session;
  private Object application;

  private FakeRequest(String method, String address) {
    int question = address.indexOf('?');
    this.method = method;
    path = question < 0 ? address : address.substring(0, question);
    query = question < 0 ? null : address.substring(question + 1);
  }

  public static FakeRequest of(String method, String address) {
    return new FakeRequest(method, address);
  }

  /** @param address the path as the client wrote it, with the query */
  public static FakeRequest get(String address) {
    return new FakeRequest("GET", address);
  }

  public static FakeRequest post(String address, String type, String body) {
    return post(address, type, body.getBytes(StandardCharsets.UTF_8));
  }

  public static FakeRequest post(String address, String type, byte[] body) {
    FakeRequest request = new FakeRequest("POST", address).header("Content-Type", type);
    request.body = body;
    return request.header("Content-Length", String.valueOf(body.length));
  }

  /** A form. The container reads the body when the program asks for a parameter, so {@link #with} says what is in it. */
  public static FakeRequest form(String address) {
    return post(address, "application/x-www-form-urlencoded", "");
  }

  /** A parameter as the container understood it. */
  public FakeRequest with(String name, String... values) {
    parameters.put(name, values);
    return this;
  }

  public FakeRequest header(String name, String... values) {
    headers.put(name, List.of(values));
    return this;
  }

  public FakeRequest attribute(String name, Object value) {
    attributes.put(name, value);
    return this;
  }

  /** How the container came to hand it out, such as {@code FORWARD}. */
  public FakeRequest type(String type) {
    this.type = type;
    return this;
  }

  public FakeRequest from(String address, int port) {
    this.address = address;
    this.port = port;
    return this;
  }

  /** @param port the one on which the program listens */
  public FakeRequest to(int port) {
    ownPort = port;
    return this;
  }

  /** Whether the program answers in another thread. */
  public FakeRequest later(boolean later) {
    this.later = later;
    return this;
  }

  public FakeRequest user(Object user) {
    this.user = user;
    return this;
  }

  public FakeRequest session(Object session) {
    this.session = session;
    return this;
  }

  /** The application that the server runs it in. */
  public FakeRequest in(Object application) {
    this.application = application;
    return this;
  }

  // What the program calls.

  public String getParameter(String name) {
    String[] values = parameters.get(name);
    String value = values == null ? null : values[0];
    OhMyRaspHooks.afterParameterAccess(value, this, name);
    return value;
  }

  public Map<String, String[]> getParameterMap() {
    OhMyRaspHooks.afterParameterAccess(parameters, this, null);
    return parameters;
  }

  /** Reads the body to its end, in pieces of {@code size} bytes. */
  public String readBody(int size) throws java.io.IOException {
    return readBody(size, piece -> {});
  }

  /** Reads the body to its end, and works on each piece before it reads the next. */
  public String readBody(int size, Consumer<String> work) throws java.io.IOException {
    var read = new java.io.ByteArrayOutputStream();
    if (stream == null) stream = new java.io.ByteArrayInputStream(body);
    var buffer = new byte[size];
    for (int count = 0; count >= 0; ) {
      Object[] token = OhMyRaspHooks.enterBodyRead(stream);
      count = stream.read(buffer, 0, size);
      OhMyRaspHooks.exitBodyRead(count, token, buffer, 0);
      if (count <= 0) continue;
      read.write(buffer, 0, count);
      work.accept(new String(buffer, 0, count, StandardCharsets.UTF_8));
    }
    return read.toString(StandardCharsets.UTF_8);
  }

  // What the agent asks.

  public String getMethod() { return method; }
  public String getRequestURI() { return path; }
  public String getQueryString() { return query; }
  public String getDispatcherType() { return type; }
  public String getRemoteAddr() { return address; }
  public int getRemotePort() { return port; }
  public int getLocalPort() { return ownPort; }
  public String getContentType() { return getHeader("Content-Type"); }
  public int getContentLength() { return headers.containsKey("Content-Length") ? body.length : -1; }
  public String getCharacterEncoding() { return null; }
  public String getHeader(String name) { return headers.containsKey(name) ? headers.get(name).get(0) : null; }
  public Enumeration<String> getHeaders(String name) { return Collections.enumeration(headers.getOrDefault(name, List.of())); }
  public Enumeration<String> getHeaderNames() { return Collections.enumeration(headers.keySet()); }
  public Object getAttribute(String name) { return attributes.get(name); }
  public Enumeration<String> getAttributeNames() { return Collections.enumeration(attributes.keySet()); }
  public String getContextPath() { return ""; }
  public String getServletPath() { return path; }
  public String getPathInfo() { return null; }
  public boolean isAsyncStarted() { return later; }
  public Object getUserPrincipal() { return user; }
  public Object getSession(boolean create) { return session; }
  public Object getServletContext() { return application; }

  /** The program puts an object of its own around a request. */
  public static final class Wrapper {
    private final Object inside;
    private final Object user;

    /** @param user whom a filter let in, or null */
    public Wrapper(Object inside, Object user) {
      this.inside = inside;
      this.user = user;
    }

    public Object getRequest() { return inside; }
    public Object getUserPrincipal() { return user; }
  }
}

package io.ohmyrasp.agent.observe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.core.Request;
import io.ohmyrasp.agent.core.Request.Input;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class InputsTest {
  private int entered;

  @AfterEach
  void leave() {
    for (; entered > 0; entered--) OhMyRaspHooks.exitHttpRequest();
  }

  private void enter(Servlet request) {
    OhMyRaspHooks.enterHttpRequest(request, null);
    entered++;
    // Nobody knows the parameters before the program has asked for them.
    OhMyRaspHooks.afterParameterAccess(OhMyRaspHooks.beforeParameterAccess(request));
  }

  private static List<String> at(String place) {
    return Inputs.of(OhMyRaspHooks.currentRequest()).inputs().stream().filter(input -> input.place().equals(place)).map(Input::text).collect(Collectors.toList());
  }

  @Test
  void theClientDidNotWriteTheAddressOfAForward() {
    enter(new Servlet("/save.action", "name=" + "a%2Bb").with("name", "a+b"));
    enter(new Servlet("/WEB-INF/result.jsp", "text=%24%7B1%2B1%7D&name=a%2Bb").with("name", "a+b").with("text", "${1+1}"));
    assertTrue(at("path").contains("save.action") && at("path").stream().noneMatch(path -> path.contains("WEB-INF")), at("path").toString());
    assertEquals(List.of(), at("parameter text"));
    assertTrue(at("parameter name").contains("a+b"));
    assertFalse(at("name").contains("text"));
  }

  @Test
  void anIncludeMayBringParametersToo() {
    enter(new Servlet("/page", "").form().with("id", "17"));
    enter(new Servlet("/page", "").form().with("id", "17").with("title", "x y").attribute("jakarta.servlet.include.query_string", "title=x+y"));
    assertEquals(List.of(), at("parameter title"));
    assertEquals(List.of("17"), at("parameter id"));
  }

  @Test
  void theServerSaysWhatAnEncodedValueMeans() {
    // The program gets what its server makes of the bytes, here in the encoding GBK.
    enter(new Servlet("/find", "name=%B9%FA%27+or+1%3D1--").with("name", "\u56fd' or 1=1--"));
    assertTrue(at("parameter name").contains("\u56fd' or 1=1--"));
  }

  @Test
  void aRequestThatWasTakenUpAgainStillHasTheClientsAddress() {
    enter(new Servlet("/later", "").type("ASYNC").attribute("jakarta.servlet.async.request_uri", "/files/a%2Fb").attribute("jakarta.servlet.async.query_string", "v=x y"));
    assertTrue(at("path").contains("/files/a/b"));
    assertTrue(at("query").contains("v=x y"));
  }

  @Test
  void aProgramThatAsksItselfIsItsOwnClient() throws Exception {
    try (var server = new ServerSocket(0); var client = new Socket()) {
      OwnConnections.opened(client, server.getInetAddress());
      client.connect(new InetSocketAddress("127.0.0.1", server.getLocalPort()));
      enter(new Servlet("/page", "").from("127.0.0.1", client.getLocalPort()));
      assertEquals(Request.Caller.ITSELF, Inputs.of(OhMyRaspHooks.currentRequest()).caller());
      leave();
      enter(new Servlet("/page", "").from("127.0.0.1", client.getLocalPort() ^ 1));
      assertEquals(Request.Caller.NOT_KNOWN, Inputs.of(OhMyRaspHooks.currentRequest()).caller());
      leave();
      enter(new Servlet("/page", "").from("192.0.2.7", client.getLocalPort()));
      assertEquals(Request.Caller.NOT_KNOWN, Inputs.of(OhMyRaspHooks.currentRequest()).caller());
    }
  }

  public static final class Servlet {
    private final String path;
    private final String query;
    private final Map<String, String[]> parameters = new LinkedHashMap<>();
    private final Map<String, Object> attributes = new HashMap<>();
    private final Map<String, String> headers = new HashMap<>();
    private String type = "REQUEST";
    private String address = "192.0.2.1";
    private int port = 1;

    Servlet(String path, String query) {
      this.path = path;
      this.query = query;
    }

    Servlet with(String name, String value) {
      parameters.put(name, new String[] {value});
      return this;
    }

    Servlet attribute(String name, Object value) {
      attributes.put(name, value);
      return this;
    }

    /** The parameters come from a form in the body. */
    Servlet form() {
      headers.put("Content-Type", "application/x-www-form-urlencoded");
      return this;
    }

    Servlet type(String type) {
      this.type = type;
      return this;
    }

    Servlet from(String address, int port) {
      this.address = address;
      this.port = port;
      return this;
    }

    public String getMethod() { return headers.isEmpty() ? "GET" : "POST"; }
    public String getRequestURI() { return path; }
    public String getQueryString() { return query; }
    public String getDispatcherType() { return type; }
    public String getRemoteAddr() { return address; }
    public int getRemotePort() { return port; }
    public Map<String, String[]> getParameterMap() { return parameters; }
    public Enumeration<String> getHeaderNames() { return Collections.enumeration(headers.keySet()); }
    public String getHeader(String name) { return headers.get(name); }
    public Enumeration<String> getAttributeNames() { return Collections.enumeration(attributes.keySet()); }
    public Object getAttribute(String name) { return attributes.get(name); }
  }
}

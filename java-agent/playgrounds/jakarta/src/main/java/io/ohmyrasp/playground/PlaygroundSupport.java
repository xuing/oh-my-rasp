package io.ohmyrasp.playground;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectOutputStream;
import java.io.StringWriter;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.rmi.Remote;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import javax.management.MBeanServer;
import javax.management.MBeanServerFactory;
import javax.management.ObjectName;
import javax.xml.XMLConstants;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

final class PlaygroundSupport {
  private static final MBeanServer PLAYGROUND_MBEAN_SERVER =
      MBeanServerFactory.newMBeanServer("ohmyrasp.playground");

  private PlaygroundSupport() {}

  static Object invokePlaygroundBroker(
      String objectName, String operation, Object[] arguments, String[] signatures)
      throws Exception {
    ObjectName name = new ObjectName(objectName);
    synchronized (PLAYGROUND_MBEAN_SERVER) {
      if (!PLAYGROUND_MBEAN_SERVER.isRegistered(name)) {
        PLAYGROUND_MBEAN_SERVER.registerMBean(new PlaygroundBroker(), name);
      }
    }
    return PLAYGROUND_MBEAN_SERVER.invoke(name, operation, arguments, signatures);
  }

  static void hook(String name, Class<?>[] parameterTypes, Object... args) throws Exception {
    try {
      Class<?> hooks = Class.forName("io.ohmyrasp.agent.hook.OhMyRaspHooks");
      hooks.getMethod(name, parameterTypes).invoke(null, args);
    } catch (ClassNotFoundException noAgent) {
      return;
    } catch (InvocationTargetException e) {
      Throwable cause = e.getCause();
      if (isOhMyRaspBlock(cause) && cause instanceof RuntimeException runtimeException) {
        throw runtimeException;
      }
      if (cause instanceof Exception exception) {
        throw exception;
      }
      if (cause instanceof Error error) {
        throw error;
      }
      throw e;
    }
  }

  static void syntheticRequest(
      String method,
      String path,
      String query,
      Map<String, List<String>> params,
      Map<String, String> headers)
      throws Exception {
    hook(
        "beforeSyntheticHttpRequest",
        new Class<?>[] {String.class, String.class, String.class, Map.class, Map.class},
        method,
        path,
        query,
        params,
        headers);
  }

  static void syntheticRequestWithBody(
      String method,
      String path,
      String query,
      Map<String, List<String>> params,
      Map<String, String> headers,
      String body)
      throws Exception {
    hook(
        "beforeSyntheticHttpRequestWithBody",
        new Class<?>[] {
          String.class, String.class, String.class, Map.class, Map.class, String.class
        },
        method,
        path,
        query,
        params,
        headers,
        body);
  }

  static boolean enterAgentRequest(HttpServletRequest request, HttpServletResponse response)
      throws Exception {
    try {
      Class<?> hooks = Class.forName("io.ohmyrasp.agent.hook.OhMyRaspHooks");
      hooks
          .getMethod("enterHttpRequest", Object.class, Object.class)
          .invoke(null, request, response);
      return true;
    } catch (ClassNotFoundException noAgent) {
      return false;
    } catch (InvocationTargetException e) {
      Throwable cause = e.getCause();
      if (isOhMyRaspBlock(cause) && cause instanceof RuntimeException runtimeException) {
        throw runtimeException;
      }
      if (cause instanceof Exception exception) {
        throw exception;
      }
      if (cause instanceof Error error) {
        throw error;
      }
      throw e;
    }
  }

  static void exitAgentRequest() {
    try {
      hook("exitHttpRequest", new Class<?>[] {});
    } catch (Exception ignored) {
      // Request teardown should never mask the playground response.
    }
  }

  static boolean isOhMyRaspBlock(Throwable throwable) {
    Throwable current = throwable;
    while (current != null) {
      if (current.getClass().getName().equals("io.ohmyrasp.agent.hook.OhMyRaspBlockException")) {
        return true;
      }
      current = current.getCause();
    }
    return false;
  }

  static String value(HttpServletRequest request, String name, String fallback) {
    String value = request.getParameter(name);
    return value == null ? fallback : value;
  }

  static String valueOrDefault(String value, String fallback) {
    return value == null || value.isBlank() ? fallback : value;
  }

  static String cookieValue(HttpServletRequest request, String name) {
    String cookie = valueOrDefault(request.getHeader("Cookie"), "");
    if (cookie.isBlank()) {
      return "";
    }
    for (String part : cookie.split(";")) {
      String[] pieces = part.trim().split("=", 2);
      if (pieces.length == 2 && pieces[0].equals(name)) {
        return pieces[1];
      }
    }
    return "";
  }

  static String requestBody(HttpServletRequest request) throws IOException {
    return new String(request.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
  }

  static String requestPathWithoutContext(HttpServletRequest request) {
    String path = request.getRequestURI();
    String context = request.getContextPath();
    if (context != null && !context.isBlank() && path.startsWith(context)) {
      path = path.substring(context.length());
    }
    return path;
  }

  static String firstLine(String value) {
    if (value == null || value.isBlank()) {
      return "";
    }
    int newline = value.indexOf('\n');
    String first = newline >= 0 ? value.substring(0, newline) : value;
    return first.length() > 120 ? first.substring(0, 120) : first;
  }

  static String[] argumentFileExpansionArguments(HttpServletRequest request) {
    String[] args = request.getParameterValues("arg");
    return args == null || args.length == 0
        ? new String[] {"help", "1", "@/var/jenkins_home/secrets/master.key"}
        : args;
  }

  static String escapeJson(String value) {
    return value.replace("\\", "\\\\").replace("\"", "\\\"");
  }

  static String jsonString(String value) {
    return value.replace("\\", "\\\\").replace("\"", "\\\"");
  }

  static String jsonStringField(String json, String field, String fallback) {
    Matcher matcher =
        Pattern.compile("\"" + Pattern.quote(field) + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"")
            .matcher(json == null ? "" : json);
    return matcher.find() ? decodeJsonString(matcher.group(1)) : fallback;
  }

  static List<String> jsonStringFieldValues(String json, String field) {
    Matcher matcher =
        Pattern.compile("\"" + Pattern.quote(field) + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"")
            .matcher(json == null ? "" : json);
    List<String> values = new ArrayList<>();
    while (matcher.find()) {
      values.add(decodeJsonString(matcher.group(1)));
    }
    return values;
  }

  static List<String> jsonStringArrayValues(String json, String field) {
    Matcher matcher =
        Pattern.compile(
                "\"" + Pattern.quote(field) + "\"\\s*:\\s*\\[(.*?)]", Pattern.DOTALL)
            .matcher(json == null ? "" : json);
    if (!matcher.find()) {
      return List.of();
    }
    Matcher itemMatcher = Pattern.compile("\"((?:\\\\.|[^\"\\\\])*)\"").matcher(matcher.group(1));
    List<String> items = new ArrayList<>();
    while (itemMatcher.find()) {
      items.add(decodeJsonString(itemMatcher.group(1)));
    }
    return items;
  }

  static String decodeJsonString(String value) {
    StringBuilder decoded = new StringBuilder(value.length());
    for (int index = 0; index < value.length(); index++) {
      char current = value.charAt(index);
      if (current != '\\' || index + 1 >= value.length()) {
        decoded.append(current);
        continue;
      }
      char escaped = value.charAt(++index);
      switch (escaped) {
        case 'b' -> decoded.append('\b');
        case 'f' -> decoded.append('\f');
        case 'n' -> decoded.append('\n');
        case 'r' -> decoded.append('\r');
        case 't' -> decoded.append('\t');
        case 'u' -> {
          if (index + 4 < value.length()) {
            String hex = value.substring(index + 1, index + 5);
            try {
              decoded.append((char) Integer.parseInt(hex, 16));
              index += 4;
            } catch (NumberFormatException ignored) {
              decoded.append("\\u").append(hex);
              index += 4;
            }
          } else {
            decoded.append("\\u");
          }
        }
        default -> decoded.append(escaped);
      }
    }
    return decoded.toString();
  }

  static String jolokiaOperationName(String operation) {
    int signatureStart = operation.indexOf('(');
    return signatureStart > 0 ? operation.substring(0, signatureStart) : operation;
  }

  static String[] jmxStringSignatures(int size) {
    String[] signatures = new String[size];
    for (int i = 0; i < size; i++) {
      signatures[i] = String.class.getName();
    }
    return signatures;
  }

  static byte[] zipArchive(String entryName, String content) throws IOException {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (ZipOutputStream output = new ZipOutputStream(bytes)) {
      output.putNextEntry(new ZipEntry(entryName));
      output.write(content.getBytes(StandardCharsets.UTF_8));
      output.closeEntry();
    }
    return bytes.toByteArray();
  }

  static byte[] serializedEvilBytes() throws IOException {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (ObjectOutputStream output = new ObjectOutputStream(bytes)) {
      output.writeObject(new EvilSerialized("poc"));
    }
    return bytes.toByteArray();
  }

  static int javaSerializationStreamOffset(byte[] bytes) {
    for (int i = 0; i <= bytes.length - 4; i++) {
      if ((bytes[i] & 0xff) == 0xac
          && (bytes[i + 1] & 0xff) == 0xed
          && bytes[i + 2] == 0
          && bytes[i + 3] == 5) {
        return i;
      }
    }
    return -1;
  }

  static Remote remoteProxy() {
    return (Remote)
        Proxy.newProxyInstance(
            PlaygroundSupport.class.getClassLoader(),
            new Class<?>[] {Remote.class},
            (proxy, method, args) -> null);
  }

  static String serializeXml(Node node) throws Exception {
    TransformerFactory factory = TransformerFactory.newInstance();
    try {
      factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
      factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
    } catch (IllegalArgumentException ignored) {
      // Some JDK transformer implementations do not expose these attributes.
    }
    var transformer = factory.newTransformer();
    transformer.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "yes");
    StringWriter writer = new StringWriter();
    transformer.transform(new DOMSource(node), new StreamResult(writer));
    return writer.toString();
  }

  static String descendantText(Element element, String localName) {
    NodeList nodes = element.getElementsByTagName("*");
    for (int i = 0; i < nodes.getLength(); i++) {
      Node node = nodes.item(i);
      if (elementNamed(node, localName)) {
        return node.getTextContent() == null ? "" : node.getTextContent();
      }
    }
    return "";
  }

  static boolean elementNamed(Node node, String localName) {
    if (!(node instanceof Element)) {
      return false;
    }
    String name = node.getLocalName();
    if (name == null || name.isBlank()) {
      name = node.getNodeName();
    }
    int prefix = name.indexOf(':');
    if (prefix >= 0) {
      name = name.substring(prefix + 1);
    }
    return localName.equals(name);
  }
}

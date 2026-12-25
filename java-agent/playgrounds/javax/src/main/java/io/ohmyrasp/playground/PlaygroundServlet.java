package io.ohmyrasp.playground;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HashMap;
import java.util.Map;
import javax.servlet.ServletException;
import javax.servlet.annotation.MultipartConfig;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * An application with a hole at every address. Each does something dangerous with what the request brought.
 *
 * <p>No attack may stand in this code, not as a default value either: the agent takes a text that is in the program for
 * the program's own, and lets it pass. The attacks are in webapp/cases.json.
 */
@WebServlet("/rasp/*")
@MultipartConfig
public final class PlaygroundServlet extends HttpServlet {

  private interface Hole {
    String use(HttpServletRequest request) throws Exception;
  }

  private final Map<String, Hole> holes = new HashMap<>();

  @Override
  public void init() throws ServletException {
    File reports = new File(System.getProperty("java.io.tmpdir"), "reports");
    File notes = new File(getServletContext().getRealPath("/"), "notes");
    try {
      Files.createDirectories(new File(reports, "2026").toPath());
      Files.createDirectories(notes.toPath());
      Files.write(new File(reports, "2026/weekly.txt").toPath(), "Nothing happened this week.".getBytes(StandardCharsets.UTF_8));
    } catch (IOException unwritable) {
      throw new ServletException(unwritable);
    }
    Folders files = new Folders(reports, notes);
    holes.put("/health", request -> "ok");
    holes.put("/ping", request -> Programs.ping(value(request, "host", "localhost")));
    holes.put("/run", request -> Programs.run(value(request, "program", "uname")));
    holes.put("/read", request -> files.read(value(request, "name", "2026/weekly.txt")));
    holes.put("/list", request -> files.list(value(request, "folder", "2026")));
    holes.put("/save", request -> files.save(value(request, "name", "todo.txt"), "Buy milk."));
    holes.put("/upload", request -> files.save(request.getPart("file")));
    holes.put("/fetch", request -> Network.fetch(value(request, "url", ""), request.getLocalPort()));
    holes.put("/lookup", request -> Network.lookup(value(request, "name", "java:comp/env")));
    holes.put("/sql", request -> Queries.sql(value(request, "value", "alice")));
    holes.put("/xpath", request -> Queries.xpath(value(request, "value", "alice")));
    holes.put("/database", request -> Queries.connect(value(request, "name", "orders")));
    holes.put("/object", request -> Documents.object(value(request, "data", "")));
    holes.put("/bean", request -> Documents.bean(value(request, "document", "<java><string>hello</string></java>")));
    holes.put("/xml", request -> Documents.xml(value(request, "document", "<order>3 apples</order>")));
    holes.put("/expression", request -> Programs.expression(value(request, "field", "length()")));
    holes.put("/template", request -> Programs.template(value(request, "text", "Best regards")));
  }

  private static String value(HttpServletRequest request, String name, String otherwise) {
    String value = request.getParameter(name);
    return value == null ? otherwise : value;
  }

  @Override
  protected void service(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
    // The page of one Tomcat sends the cases to the others.
    response.setHeader("Access-Control-Allow-Origin", "*");
    String path = String.valueOf(request.getPathInfo());
    if (path.equals("/ui") || path.equals("/blocked")) {
      request.getRequestDispatcher(path + ".html").forward(request, response);
      return;
    }
    Hole hole = holes.get(path);
    if (hole == null) {
      response.sendError(HttpServletResponse.SC_NOT_FOUND);
      return;
    }
    String answer;
    try {
      answer = hole.use(request);
    } catch (Exception failure) {
      // The agent has sent the client to the page that says why it stopped this. An error page would hide that.
      if (response.getStatus() == HttpServletResponse.SC_FOUND) return;
      throw new ServletException(failure);
    }
    response.setContentType("text/plain;charset=UTF-8");
    response.getWriter().println(answer);
  }
}

"""Tomcat with its manager: an administrator and a robot bring programs, and visitors use the pages in them."""
import html
import re
from urllib.parse import urlencode

TOP = '<%@ page contentType="text/html; charset=UTF-8" import="java.io.*, java.nio.file.*, java.util.*" %><%! static String text(String s) { return s == null ? "" : s.replace("&", "&amp;").replace("<", "&lt;").replace("\\"", "&quot;"); } %>'
PAGES = {
    "WEB-INF/web.xml": """<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee" version="6.0"><display-name>Shop of O'Brien &amp; Sons</display-name>
      <servlet><servlet-name>notes</servlet-name><jsp-file>/notes.jsp</jsp-file><multipart-config/></servlet><servlet-mapping><servlet-name>notes</servlet-name><url-pattern>/notes</url-pattern></servlet-mapping>
      <error-page><error-code>404</error-code><location>/missing.jsp</location></error-page></web-app>""",
    "WEB-INF/docs/Tea & cups.txt": "Tea is < 5 and it's good",
    "index.jsp": TOP + """<% session.setAttribute("name", request.getParameter("name")); %><html><head><title>VERSION</title><script>var greeting = "hello";</script></head>
      <body onload="document.title = greeting"><p>Hello <%= text(request.getParameter("name")) %></p><form><input name="name" value="<%= text(request.getParameter("name")) %>"></form>
      <jsp:include page="${empty param.page ? 'about' : param.page}.jsp"><jsp:param name="from" value="index"/></jsp:include></body></html>""",
    "about.jsp": TOP + """<p>${1 + 1} of us sell tea<% for (String each : List.of("green", "black")) { %>, <%= each %><% } %></p>""",
    "more/prices.jsp": TOP + """<p>From <%= text(request.getParameter("from")) %>: ${param.price * 2}</p>""",
    "docs.jsp": TOP + """<%= text(Files.readString(Path.of(application.getRealPath("/WEB-INF/docs"), request.getParameter("file")))) %>""",
    "notes.jsp": TOP + """<% File kept = new File(application.getRealPath("/"), "kept"); kept.mkdirs();
      if (request.getMethod().equals("POST")) { var part = request.getPart("file"); part.write(new File(kept, part.getSubmittedFileName()).getPath()); response.sendRedirect(request.getContextPath() + "/notes"); return; }
      for (String each : kept.list()) { %><li><a href="kept/<%= java.net.URLEncoder.encode(each, "UTF-8").replace("+", "%20") %>"><%= text(each) %></a></li><% } %>""",
    "missing.jsp": TOP + """<p>There is no <%= text((String) request.getAttribute("jakarta.servlet.error.request_uri")) %></p>"""}
# What monitoring products and jconsole do: they read every value there is, ask for the threads and the classes, and change something now and then.
WATCH = """import java.util.*;
import javax.management.*;
import javax.management.openmbean.CompositeData;
import javax.management.remote.*;

public class Watch {
  public static void main(String[] a) throws Exception {
    var url = new JMXServiceURL("service:jmx:rmi:///jndi/rmi://" + a[0] + ":9010/jmxrmi");
    try (var line = JMXConnectorFactory.connect(url, Map.of(JMXConnector.CREDENTIALS, new String[] {"watch", "company-3"}))) {
      MBeanServerConnection server = line.getMBeanServerConnection();
      int values = 0;
      var missing = new TreeSet<String>();
      for (int round = 0; round < 3; round++) {
        for (ObjectName name : server.queryNames(null, null)) {
          for (MBeanAttributeInfo each : server.getMBeanInfo(name).getAttributes()) {
            try {
              server.getAttribute(name, each.getName());
              values++;
            } catch (Exception | Error no) {
              missing.add(each.getName());
            }
          }
        }
      }
      var commands = new ObjectName("com.sun.management:type=DiagnosticCommand");
      server.invoke(new ObjectName("java.lang:type=Memory"), "gc", null, null);
      var threads = (CompositeData[]) server.invoke(new ObjectName("java.lang:type=Threading"), "dumpAllThreads", new Object[] {true, true}, new String[] {"boolean", "boolean"});
      var many = (String) server.invoke(commands, "gcClassHistogram", new Object[] {new String[0]}, new String[] {String[].class.getName()});
      server.invoke(new ObjectName("com.sun.management:type=HotSpotDiagnostic"), "setVMOption", new Object[] {"HeapDumpOnOutOfMemoryError", "true"}, new String[] {"java.lang.String", "java.lang.String"});
      var reload = server.queryNames(new ObjectName("Catalina:j2eeType=WebModule,name=//localhost/examples,*"), null).iterator().next();
      server.invoke(reload, "reload", null, null);
      System.out.println("read " + values + " values, not " + missing + ", " + (threads.length > 5) + " threads, " + many.contains("java.lang.String") + ", " + server.invoke(commands, "vmVersion", null, null).toString().split("\\n")[1]);
    }
  }
}
"""
IMAGE = "tomcat:10.1.63-jdk21-temurin-noble"
CONTAINER = "ohmyrasp-everyday-tomcat"
WATCHED = " ".join(f"-D{name}" for name in ("com.sun.management.jmxremote.port=9010", "com.sun.management.jmxremote.rmi.port=9010", "com.sun.management.jmxremote.ssl=false",
    "com.sun.management.jmxremote.password.file=/tmp/jmx/password", "com.sun.management.jmxremote.access.file=/tmp/jmx/access", f"java.rmi.server.hostname={CONTAINER}"))
START = """mkdir -p /tmp/jmx && echo 'watch company-3' > /tmp/jmx/password && echo 'watch readwrite' > /tmp/jmx/access && chmod 600 /tmp/jmx/*
cp -r webapps.dist/* webapps/
sed -i 's|allow="[^"]*"|allow="0.0.0.0/0"|' webapps/*/META-INF/context.xml
sed -i 's|</tomcat-users>|<user username="ann" password="company-1" roles="manager-gui,admin-gui"/><user username="robot" password="company-2" roles="manager-script,manager-jmx"/>&|' conf/tomcat-users.xml
exec catalina.sh run"""


def use(product):
    def war(version):
        return product.packed({name: text.replace("VERSION", version) for name, text in PAGES.items()})

    product.start(IMAGE, 8080, "sh", "-c", START, ready="/", env={"CATALINA_OPTS": WATCHED})

    product.does("lets its administrator in, who mistypes the password first")
    product.user("ann:company-2").get("/manager/html", expect=401)
    admin = product.user("ann:company-1")

    def does(what, page="manager", **form):
        """Presses a button of the manager. Each has a word in its address that only this page knows."""
        shown = admin.get(f"/{page}/html").text
        return admin.post(next(each for each in map(html.unescape, re.findall(r'(?:action|href)="([^"]+)"', shown)) if re.search(what, each)), **form)

    # Tomcat unpacks the pages of the program, whose names the client chose.
    product.does("gets a program that its administrator uploads")
    does("/html/upload", files={"deployWar": ("tea shop.war", "application/octet-stream", war("one"))}, says="tea%20shop")
    does("/html/deploy", form={"deployPath": "/second", "deployVersion": "7", "deployConfig": "", "deployWar": "/usr/local/tomcat/webapps.dist/examples"}, says="OK - Deployed")

    # With a tag, Tomcat keeps the archive in its work directory first.
    product.does("gets a program from the robot that builds it")
    robot = product.program("robot:company-2")
    built = war("one")
    robot.put("/manager/text/deploy?path=/shop&update=true&tag=build-1", data=built, says="OK - Deployed")
    robot.put("/manager/text/deploy?path=/shop&update=true&tag=build-2", data=war("two"), says="OK - Deployed")
    robot.get("/manager/text/list", says="/shop:running")
    robot.get("/manager/text/serverinfo", says="Tomcat Version")
    robot.get("/manager/jmxproxy?qry=Catalina:type=Manager,context=/shop,*", says="activeSessions")
    robot.get("/manager/jmxproxy/?set=Catalina:type=Manager,context=/shop,host=localhost&att=maxActiveSessions&val=1000", says="OK - Attribute set")

    product.does("shows the pages to visitors")
    visitor = product.user()
    for name in ("O'Brien", "a < b; 50% off & more", "${1+1} <%= 1 %> $(date)", "<b>Ann</b> <script>1</script>", "SELECT 1 -- ../"):
        visitor.get("/shop/index.jsp?" + urlencode({"name": name}), says="Hello ")
    visitor.get("/shop/?" + urlencode({"page": "more/prices", "price": "4"}), says="From index: 8")
    visitor.get("/tea%20shop/docs.jsp?" + urlencode({"file": "Tea & cups.txt"}), says="it's good")
    visitor.get("/shop/it's%20not%20here%3C5?x=1", expect=404, says="There is no /shop/it's%20not%20here%3C5")
    visitor.get("/examples/jsp/jsp2/el/basic-arithmetic.jsp", says="JSP 2.0 Expression Language")
    visitor.get("/examples/servlets/servlet/SessionExample?" + urlencode({"dataname": "it's", "datavalue": "a < b"}), says="a &lt; b")

    product.does("keeps the files of visitors")
    for name, content in {"O'Brien's list.txt": b"tea; it's < 5 | 50%\n../a\n", "page.html": b"<script>alert('hello')</script>", "small.png": bytes.fromhex("89504e470d0a1a0a") + b"\0" * 20}.items():
        visitor.post("/shop/notes", files={"file": (name, "application/octet-stream", content)}, expect=302)
    visitor.get("/shop/notes", says="O'Brien's list.txt")
    visitor.get("/shop/kept/O'Brien's%20list.txt", says="it's < 5")
    visitor.get("/shop/kept/page.html", says="hello")

    product.does("lets its administrator look after the programs")
    does("/html/sessions.*path=/shop&", says="Sessions Administration")
    does("/html/expire.*path=/shop&", form={"idle": "30"}, says="OK - ")
    does("/html/reload.*path=/shop&", says="OK - Reloaded")
    visitor.get("/shop/?name=Ann", says="Hello Ann")
    does("/html/undeploy.*path=/second&", says="OK - Undeployed")
    does("/host-manager/html/add", "host-manager", form={"name": "shop.company.example", "aliases": "tea.company.example", "appBase": "shop", "autoDeploy": "on", "deployOnStartup": "on", "manager": "on"}, says="shop.company.example")
    product.user(Host="shop.company.example").get("/manager/html", expect=(200, 401, 403, 404))

    # The robot has just sent the first of these archives itself. Visitors have asked for its pages when Tomcat deletes them
    # and unpacks the second one, which has the same file names.
    product.does("gets a program and its next version as files that somebody copies, while visitors use it")
    for version, archive in (("one", built), ("three", war("three"))):
        product.within("", "sh", "-c", "cat > /tmp/tea.war && mv /tmp/tea.war /usr/local/tomcat/webapps/tea.war", stdin=archive)
        for _ in range(40):
            if f"<title>{version}</title>" in visitor.get("/tea/", expect=(200, 404)).text:
                break
            product.pause(1)
        visitor.get("/tea/index.jsp?name=Ann", says=f"<title>{version}</title>")
        visitor.get("/tea/more/prices.jsp?price=4", says=": 8")

    product.does("is watched by the monitoring of the company, and by an administrator at home")
    for place, options in (("monitor", ()), ("home", ("--network", "ohmyrasp-everyday-outside"))):
        product.machine(place, IMAGE, "sleep", "infinity", options=options)
        product.within(place, "sh", "-c", "cat > /tmp/Watch.java", stdin=WATCH.encode())
        read = product.within(place, "java", "/tmp/Watch.java", CONTAINER, seconds=1)
        assert "JDK 21" in read and int(read.split()[1]) > 1000, read
        product.user().get("/examples/", says="Apache Tomcat Examples")

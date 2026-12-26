"""Jetty: somebody copies programs into its directory, and visitors use them, also while the next version comes."""
import re
from urllib.parse import urlencode

TOP = '<%@ page contentType="text/html; charset=UTF-8" import="java.io.*, java.util.*, jakarta.servlet.http.Part" %><%! static String text(String s) { return s == null ? "" : s.replace("&", "&amp;").replace("<", "&lt;").replace("\\"", "&quot;"); } %>'
PAGES = {
    "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
    "WEB-INF/web.xml": """<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee" version="6.1"><display-name>Shop of O'Brien &amp; Sons</display-name>
      <servlet><servlet-name>notes</servlet-name><jsp-file>/notes.jsp</jsp-file><multipart-config/></servlet><servlet-mapping><servlet-name>notes</servlet-name><url-pattern>/notes</url-pattern></servlet-mapping>
      <security-constraint><web-resource-collection><web-resource-name>orders</web-resource-name><url-pattern>/orders/*</url-pattern></web-resource-collection><auth-constraint><role-name>clerk</role-name></auth-constraint></security-constraint>
      <login-config><auth-method>FORM</auth-method><form-login-config><form-login-page>/login.jsp</form-login-page><form-error-page>/login.jsp?again=1</form-error-page></form-login-config></login-config>
      <security-role><role-name>clerk</role-name></security-role>
      <error-page><error-code>404</error-code><location>/missing.jsp</location></error-page></web-app>""",
    "index.jsp": TOP + """<html><head><title>VERSION</title></head><body><p>Hello <%= text(request.getParameter("name")) %></p><form><input name="name" value="<%= text(request.getParameter("name")) %>"></form>
      <jsp:include page="${empty param.page ? 'about' : param.page}.jsp"><jsp:param name="from" value="index"/></jsp:include></body></html>""",
    "about.jsp": TOP + """<p>${1 + 1} of us sell tea<% for (String each : List.of("green", "black")) { %>, <%= each %><% } %></p>""",
    "more/prices.jsp": TOP + """<p>From <%= text(request.getParameter("from")) %>: ${param.price * 2}</p>""",
    "login.jsp": TOP + """<form method="post" action="j_security_check"><input name="j_username"><input name="j_password" type="password"></form><%= request.getParameter("again") == null ? "" : "Try again" %>""",
    "orders/index.jsp": TOP + """<p><%= text(request.getRemoteUser()) %> sees the orders of <%= text(request.getParameter("day")) %></p>""",
    "notes.jsp": TOP + """<% File kept = new File(application.getRealPath("/"), "kept"); kept.mkdirs();
      if (request.getMethod().equals("POST")) { Part part = request.getPart("file"); part.write(new File(kept, part.getSubmittedFileName()).getPath()); response.sendRedirect(request.getContextPath() + "/notes"); return; }
      for (String each : kept.list()) { %><li><a href="kept/<%= java.net.URLEncoder.encode(each, "UTF-8").replace("+", "%20") %>"><%= text(each) %></a></li><% } %>""",
    "missing.jsp": TOP + """<p>There is no <%= text((String) request.getAttribute("jakarta.servlet.error.request_uri")) %></p>"""}
# It says where the program is and how it is called.
CONTEXT = """<?xml version="1.0"?><!DOCTYPE Configure PUBLIC "-//Jetty//Configure//EN" "https://jetty.org/configure_10_0.dtd">
<Configure class="org.eclipse.jetty.ee11.webapp.WebAppContext"><Set name="contextPath">/tea</Set><Set name="war"><Property name="jetty.base"/>/programs/tea shop</Set></Configure>"""
START = """java -jar "$JETTY_HOME/start.jar" --add-modules=ee11-deploy,ee11-jsp,static-deploy,loginservice-hash
rm -f etc/realm.properties && echo 'ann: Green-cups-1,clerk' > etc/realm.properties
exec /docker-entrypoint.sh jetty.deploy.scanInterval=1"""


def use(product):
    def war(version):
        return product.packed({name: text.replace("VERSION", version) for name, text in PAGES.items()})

    def copies(files, below="webapps"):
        """Somebody on the machine copies files, and each appears there when it is complete."""
        for name, content in files.items():
            product.within("", "sh", "-c", 'mkdir -p "$(dirname "$1")" && cat > /tmp/copy && mv /tmp/copy "$1"', "sh", f"{below}/{name}", stdin=content if isinstance(content, bytes) else content.encode())

    def shows(path, says, seconds=60):
        """A visitor reloads a page until it says something. The server looks for new files every second. Who comes while it changes the program may find his session gone."""
        for _ in range(seconds):
            shown = visitor.get(path, expect=(200, 404, 500, 503))
            assert shown.status != 500 or "not resident" in shown.text or "Not started" in shown.text, shown.text[:900]
            if shown.status == 200 and says in shown.text:
                return
            product.pause(1)
        visitor.get(path, says=says)

    product.start("jetty:12.1.16-jdk21-eclipse-temurin", 8080, "sh", "-c", START, java="JAVA_OPTIONS", status=404)
    visitor = product.user()

    product.does("gets a program that somebody copies into its directory")
    copies({"shop.war": war("one")})
    shows("/shop/", "<title>one</title>")
    copies({"static/index.html": "<h1>It's open; 50% off</h1>", "static/pictures/cup & saucer.svg": "<svg xmlns='http://www.w3.org/2000/svg'><circle r='4'/></svg>"})

    product.does("shows the pages to visitors")
    for name in ("O'Brien", "a < b; 50% off & more", "${1+1} <%= 1 %> $(date)", "<b>Ann</b> <script>1</script>", "SELECT 1 -- ../"):
        visitor.get("/shop/index.jsp?" + urlencode({"name": name}), says="Hello ")
    visitor.get("/shop/?" + urlencode({"page": "more/prices", "price": "4"}), says="From index: 8")
    visitor.get("/shop/it's%20not%20here?x=1", expect=404, says="There is no /shop/it's%20not%20here")

    product.does("lets a clerk in, who mistypes the password first")
    clerk = product.user()
    clerk.get("/shop/orders/?day=2026-12-01", expect=(200, 302, 303))
    clerk.post("/shop/j_security_check", form={"j_username": "ann", "j_password": "it's; wrong"}, expect=(200, 302, 303))
    clerk.get("/shop/orders/?day=2026-12-01", expect=(200, 302, 303))
    clerk.post("/shop/j_security_check", form={"j_username": "ann", "j_password": "Green-cups-1"}, expect=(302, 303))
    clerk.get("/shop/orders/?day=2026-12-01", says="ann sees the orders of 2026-12-01")

    product.does("keeps the files of visitors")
    for name, content in {"O'Brien's list.txt": b"tea; it's < 5 | 50%\n../a\n", "page.html": b"<script>alert('hello')</script>", "small.png": bytes.fromhex("89504e470d0a1a0a") + b"\0" * 20}.items():
        visitor.post("/shop/notes", files={"file": (name, "application/octet-stream", content)}, expect=(302, 303))
    visitor.get("/shop/notes", says="O'Brien's list.txt")
    visitor.get("/shop/kept/O'Brien's%20list.txt", says="it's < 5")

    # Visitors have asked for these pages, and some look for the archive itself.
    product.does("gets the next version while visitors use it")
    visitor.get("/shop.war", expect=404)
    visitor.get("/shop/WEB-INF/web.xml", expect=404)
    visitor.get("/shop/?" + urlencode({"name": "/shop/more/prices.jsp", "back": "/shop/about.jsp"}), says="<title>one</title>")
    copies({"shop.war": war("two")})
    shows("/shop/index.jsp?name=Ann", "<title>two</title>")
    visitor.get("/shop/more/prices.jsp?price=4", says=": 8")

    product.does("gets a program that is unpacked already, with a file that says how it is called")
    copies({name: text.replace("VERSION", "tea") for name, text in PAGES.items()}, "programs/tea shop")
    copies({"tea.xml": CONTEXT})
    shows("/tea/", "<title>tea</title>")
    copies({"index.jsp": PAGES["index.jsp"].replace("VERSION", "more tea")}, "programs/tea shop")
    shows("/tea/index.jsp", "<title>more tea</title>")

    product.does("loses a program that nobody needs any more")
    product.within("", "rm", "webapps/shop.war")
    for _ in range(60):
        if visitor.get("/shop/", expect=(200, 404, 503)).status == 404:
            break
        product.pause(1)
    visitor.get("/shop/", expect=404)
    visitor.get("/tea/more/prices.jsp?price=4", says=": 8")

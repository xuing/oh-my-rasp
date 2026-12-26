"""Payara: programs come through its web console, from a robot, from the command line and as files that somebody copies."""
import re
from html import unescape
from urllib.parse import urlencode

IMAGE = "payara/server-full:7.2026.12"
TOP = '<%@ page contentType="text/html; charset=UTF-8" %><%! static String text(String s) { return s == null ? "" : s.replace("&", "&amp;").replace("<", "&lt;"); } %>'
PAGES = {
    "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
    "WEB-INF/web.xml": """<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee" version="6.0"><display-name>Shop of O'Brien &amp; Sons</display-name></web-app>""",
    "WEB-INF/docs/Tea & cups.txt": "Tea is < 5 and it's good",
    "index.jsp": TOP + """<h1>VERSION</h1><p>Hello <%= text(request.getParameter("name")) %>: ${1 + 1} cups</p><%@ include file="WEB-INF/end.jspf" %>""",
    "WEB-INF/end.jspf": "<p>It's open on <%= java.time.LocalDate.now() %></p>"}
ADMINISTRATION = "/opt/payara/appserver/glassfish/domains/domain1"


def deploy(console, name, content):
    """Fills in the page "Deploy Applications or Modules" as its own script does when somebody chooses a file."""
    page = console.get("/common/applications/uploadFrame.jsf", says="Deploy Applications or Modules").text
    fields = {}
    for tag in re.findall("<(?:input|select)[^>]*>", page):
        said = {word: unescape(value) for word, value in re.findall(r'([\w-]+)="([^"]*)"', tag)}
        if said.get("type") in ("submit", "file") or said.get("type") in ("checkbox", "radio") and "checked" not in said or "name" not in said:
            continue
        chosen = name if said["name"].endswith(":nameProp:appName") else "war" if said["name"].endswith(":type:appType") else said.get("value", "")
        fields[said["name"]] = chosen
    fields |= {"form:sheet1:section1:prop1:extension": ".war", "form:war:psection:cxp:ctx": "/" + name, "form:title:topButtons:uploadButton": "  OK  ",
        "form:targetSection:targetSectionId:addRemoveProp:commonAddRemove_list_value": "server",
        "form:sheet1:section1:prop1:fileupload": (f"{name} shop.war", "application/octet-stream", content)}
    console.post("/common/applications/uploadFrame.jsf", files=fields, expect=302)


def use(product):
    def war(version):
        return product.packed({name: text.replace("VERSION", version) for name, text in PAGES.items()})

    product.start(IMAGE, 8080)
    visitor = product.user()
    # Payara opens the port of its console a moment after the one for visitors.
    administration = product.base.replace("http:", "https:").replace(":8080", ":4848")
    product.wait(administration + "/common/index.jsf")

    product.does("lets its administrator in, and hears a mistyped password first")
    ann = product.user()
    ann.base = administration
    # Payara loads its console when somebody asks for it for the first time.
    for _ in range(90):
        if "j_security_check" in ann.get("/common/index.jsf").text:
            break
        product.pause(2)
    ann.post("/j_security_check", form={"j_username": "admin", "j_password": "admim", "loginButton": "Login"}, says="Authentication Failed")
    ann.post("/j_security_check", form={"j_username": "admin", "j_password": "admin", "loginButton": "Login"}, expect=302)
    ann.get("/common/index.jsf", says="Common Tasks")

    # Payara unpacks the pages of a program into a directory of its own, however that came.
    product.does("gets a program that its administrator uploads")
    deploy(ann, "tea", war("one"))
    visitor.get("/tea/?" + urlencode({"name": "O'Brien; a < b"}), says="<h1>one</h1>")
    ann.get("/common/applications/applications.jsf?bare=true", says="tea")

    product.does("lets a robot in that brings a program")
    applications = "/management/domain/applications/application"
    robots = [product.program(f"admin:{password}", X_Requested_By="payara", Accept="application/json") for password in ("admim", "admin")]
    for robot in robots:
        robot.base = administration
    robots[0].get(applications, expect=401)
    # Finding 58: Payara deletes the files of the first version while it holds the second one, which has files of the same names.
    for version in ("one", "two"):
        robots[1].post(applications, files={"id": ("shop.war", "application/octet-stream", war(version)), "name": "shop", "contextroot": "/shop", "force": "true"}, says="SUCCESS")
        visitor.get("/shop/", says=f"<h1>{version}</h1>")

    product.does("gets programs from its own machine: with the command line, and as a file that somebody copies")
    product.within("", "sh", "-c", "cat > /tmp/notes.war", stdin=war("three"))
    product.within("", "asadmin", "--user=admin", "--passwordfile=/opt/payara/passwordFile", "deploy", "--contextroot=/notes", "/tmp/notes.war", seconds=1)
    visitor.get("/notes/", says="<h1>three</h1>")
    # Somebody named another program a moment ago.
    product.within("", "cp", "/tmp/notes.war", f"{ADMINISTRATION}/autodeploy/byhand.war")
    product.within("", "test", "-e", f"{ADMINISTRATION}/autodeploy/byhand.war_deployed", seconds=60)
    visitor.get("/byhand/", says="<h1>three</h1>")

    product.does("gets a program from the command line on his machine at home, and loses it again")
    product.machine("home", IMAGE, "infinity", options=("--network", "ohmyrasp-everyday-outside", "--entrypoint", "sleep"))
    product.within("home", "sh", "-c", "cat > /tmp/plans.war", stdin=war("four"))
    server = administration.split("//")[1].split(":")[0]
    def types(*command, says):
        # The certificate of the server is one that it made itself, so the command line asks first.
        said = product.within("home", "asadmin", "--host", server, "--port", "4848", "--secure", "--user=admin", "--passwordfile=/opt/payara/passwordFile", *command, stdin=b"y\n", seconds=1)
        assert says in said, (command, said[-600:])
    types("deploy", "--contextroot=/plans", "/tmp/plans.war", says="Application deployed")
    visitor.get("/plans/", says="<h1>four</h1>")
    types("list-applications", says="plans")
    types("set", "server.network-config.network-listeners.network-listener.http-listener-1.enabled=true", says="executed successfully")
    types("undeploy", "plans", says="executed successfully")
    visitor.get("/plans/", expect=404)

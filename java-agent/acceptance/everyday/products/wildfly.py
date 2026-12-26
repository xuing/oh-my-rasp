"""WildFly: an administrator brings programs, a driver and a data source through its console, and visitors use the program."""
import base64
import hashlib
import json
import re
import struct
import urllib.request
from urllib.parse import urlencode

DRIVER = "https://repo1.maven.org/maven2/org/postgresql/postgresql/42.7.8/postgresql-42.7.8.jar"
IMAGE = "quay.io/wildfly/wildfly:42.0.1.Final-jdk21"
START = "cd /opt/jboss/wildfly/bin && ./add-user.sh -u ann -p Green-cups-1 --silent && ./add-user.sh -a -u shop -p Green-cups-2 --silent && exec /opt/jboss/wildfly/bin/standalone.sh -b 0.0.0.0 -bmanagement 0.0.0.0"
TOP = '<%@ page contentType="text/html; charset=UTF-8" import="java.sql.*, javax.naming.*, javax.sql.*" %><%! static String text(String s) { return s == null ? "" : s.replace("&", "&amp;").replace("<", "&lt;"); } %>'
PAGES = {
    "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
    "WEB-INF/web.xml": """<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee" version="6.0"><display-name>Shop of O'Brien &amp; Sons</display-name></web-app>""",
    "WEB-INF/jboss-web.xml": "<jboss-web><context-root>/shop</context-root></jboss-web>",
    "index.jsp": TOP + """<h1>VERSION</h1><p>Hello <%= text(request.getParameter("name")) %>: ${1 + 1} cups</p><%@ include file="WEB-INF/end.jspf" %>""",
    "WEB-INF/end.jspf": "<p>It's open on <%= java.time.LocalDate.now() %></p>",
    "goods.jsp": TOP + """<% try (Connection c = ((DataSource) new InitialContext().lookup("java:/shop")).getConnection(); PreparedStatement s = c.prepareStatement("select name from goods where name like ? order by name")) {
      s.setString(1, "%" + request.getParameter("name") + "%"); ResultSet found = s.executeQuery(); while (found.next()) { %><li><%= text(found.getString(1)) %></li><% } } %>"""}

# A program that others call as if it were on their machine. What they send are objects of the company's own classes.
CALLED = {
    "Teas.java": """package company;
@jakarta.ejb.Remote
public interface Teas {
  Order order(Order wanted, java.util.Map<String, java.util.List<String>> more);
  java.util.List<String> kinds(String like);
}
""",
    "Order.java": """package company;
public class Order implements java.io.Serializable {
  private static final long serialVersionUID = 1;
  public final String name;
  public final java.math.BigDecimal price;
  public final java.time.LocalDate day;
  public final java.util.List<String> notes = new java.util.ArrayList<>();
  public Order(String name, String price, java.time.LocalDate day) { this.name = name; this.price = new java.math.BigDecimal(price); this.day = day; }
}
""",
    "TeasBean.java": """package company;
@jakarta.ejb.Stateless
public class TeasBean implements Teas {
  @jakarta.annotation.Resource private jakarta.ejb.SessionContext who;
  public Order order(Order wanted, java.util.Map<String, java.util.List<String>> more) {
    wanted.notes.add(who.getCallerPrincipal().getName() + " ordered " + wanted.name + " with " + new java.util.TreeMap<>(more));
    return wanted;
  }
  public java.util.List<String> kinds(String like) { if (like.isEmpty()) throw new IllegalArgumentException("no '" + like + "'"); return java.util.List.of("green " + like, "black; " + like); }
}
""",
    "Call.java": """package company;
import java.util.*;
import javax.naming.*;
public class Call {
  public static void main(String[] a) throws Exception {
    var asks = new Properties();
    asks.put(Context.INITIAL_CONTEXT_FACTORY, "org.wildfly.naming.client.WildFlyInitialContextFactory");
    asks.put(Context.PROVIDER_URL, "remote+http://" + a[0] + ":8080");
    asks.put(Context.SECURITY_PRINCIPAL, "shop");
    asks.put(Context.SECURITY_CREDENTIALS, "Green-cups-2");
    var teas = (Teas) new InitialContext(asks).lookup("ejb:/tea/TeasBean!company.Teas");
    for (int i = 0; i < 20; i++) {
      Order got = teas.order(new Order("O'Brien & Sons: a < b, 50% off; ${name} " + i, "12.50", java.time.LocalDate.of(2026, 12, 26)), Map.of("where", List.of("name = 'x'", "/srv/tea/../cups"), "how", new ArrayList<>(List.of("cold"))));
      if (i == 19) System.out.println(got.notes + " " + got.price + " " + got.day + " " + teas.kinds("tea"));
    }
    try { teas.kinds(""); } catch (Exception no) { System.out.println(no.getClass().getName() + " " + no.getMessage()); }
  }
}
"""}


def dmr(value):
    """What the console's own scripts make of an operation before they send it."""
    def said(words):
        return struct.pack(">H", len(words.encode())) + words.encode()
    if isinstance(value, bool):
        return b"Z" + bytes([value])
    if isinstance(value, int):
        return b"I" + struct.pack(">i", value)
    if isinstance(value, str):
        return b"s" + said(value)
    if isinstance(value, list):
        return b"l" + struct.pack(">i", len(value)) + b"".join(map(dmr, value))
    return b"o" + struct.pack(">i", len(value)) + b"".join(said(name) + dmr(each) for name, each in value.items())


class Console:
    """Its address has a port of its own, and it asks for a sum over the password each time."""

    def __init__(self, product, name, password, is_program=False):
        self.name, self.password = name, password
        self.user = product.program() if is_program else product.user()
        self.user.base = product.base.replace(":8080", ":9990")

    def post(self, path, headers=None, **more):
        asked = dict(re.findall(r'(\w+)="?([^",]+)', self.user.post(path, expect=401).headers["WWW-Authenticate"]))

        def md5(*words):
            return hashlib.md5(":".join(words).encode()).hexdigest()
        said = md5(md5(self.name, asked["realm"], self.password), asked["nonce"], "00000001", "c0ffee", "auth", md5("POST", path))
        answer = f'Digest username="{self.name}", realm="{asked["realm"]}", nonce="{asked["nonce"]}", uri="{path}", algorithm=MD5, response="{said}", opaque="{asked["opaque"]}", qop=auth, nc=00000001, cnonce="c0ffee"'
        return self.user.post(path, **more, headers={"Accept": "application/json", **(headers or {}), "Authorization": answer})

    @staticmethod
    def hears(answer, says):
        """The console is answered in the form in which it asks."""
        words = base64.b64decode(answer.body)
        assert says.encode() in words, words[:600]

    def does(self, operation, *at, says="success", **words):
        """Sends one operation as the console does. `at` is the place in the tree of its settings."""
        what = {"address": [{name: value} for name, value in at], "operation": operation, **words}
        self.hears(self.post("/management", data=base64.b64encode(dmr(what)), headers={"Content-Type": "application/dmr-encoded", "X-Management-Client-Name": "HAL"}), says)

    def brings(self, name, content):
        """Uploads a file with the operation that uses it."""
        what = {"address": [{"deployment": name}], "operation": "add", "runtime-name": name, "enabled": True, "content": [{"input-stream-index": 0}]}
        self.hears(self.post("/management-upload", files={name: (name, "application/octet-stream", content), "operation": ("blob", "application/dmr-encoded", base64.b64encode(dmr(what)))}), "success")


def use(product):
    with urllib.request.urlopen(DRIVER, timeout=60) as reply:
        driver = reply.read()
    database = product.machine("database", "postgres:18-alpine", env={"POSTGRES_USER": "shop", "POSTGRES_PASSWORD": "company-1"})
    product.within("database", "psql", "-h", "127.0.0.1", "-U", "shop", "-c", "create table goods (name text); insert into goods values ('O''Brien''s tea'), ('a < b')")

    def war(version, place="shop"):
        return product.packed({name: text.replace("VERSION", version).replace("/shop</context", f"/{place}</context") for name, text in PAGES.items()})

    product.start(IMAGE, 8080, "sh", "-c", START)
    product.wait(product.base.replace(":8080", ":9990") + "/management", status=401)

    product.does("lets its administrator in, who mistypes the password first")
    Console(product, "ann", "Green-cups-2").post("/management", data={"operation": "whoami"}, expect=401)
    admin = Console(product, "ann", "Green-cups-1")
    admin.does("whoami", says="ann")

    # WildFly unpacks the pages of a program into a directory of its own, however that came.
    product.does("gets a program that its administrator uploads")
    admin.brings("tea shop.war", war("one"))
    visitor = product.user()
    visitor.get("/shop/?" + urlencode({"name": "O'Brien; a < b"}), says="<h1>one</h1>")

    product.does("gets a driver and a data source")
    admin.brings("postgresql-42.7.8.jar", driver)
    shop = ("subsystem", "datasources"), ("data-source", "shop")
    admin.does("add", *shop, **{"jndi-name": "java:/shop", "driver-name": "postgresql-42.7.8.jar", "connection-url": f"jdbc:postgresql://{database}:5432/shop", "user-name": "shop", "password": "company-1", "check-valid-connection-sql": "SELECT 1", "min-pool-size": 1, "enabled": True})
    admin.does("test-connection-in-pool", *shop)
    for name, says in (("O'Brien", "O'Brien's tea"), ("a < b", "a &lt; b"), ("' or 1 = 1 --", "")):
        visitor.get("/shop/goods.jsp?" + urlencode({"name": name}), says=says)

    product.does("gets a new version from the robot that builds it")
    robot = Console(product, "ann", "Green-cups-1", is_program=True)
    known = robot.post("/management/add-content", files={"file": ("shop.war", "application/octet-stream", war("two"))}, says="BYTES_VALUE").json()["result"]
    robot.post("/management", data={"operation": "full-replace-deployment", "name": "tea shop.war", "runtime-name": "tea shop.war", "content": [{"hash": known}], "enabled": True}, says="success")
    visitor.get("/shop/", says="<h1>two</h1>")

    product.does("gets a program from the command line on its own machine")
    product.within("", "sh", "-c", "cat > /tmp/notes.war", stdin=war("three", "notes"))
    product.within("", "/opt/jboss/wildfly/bin/jboss-cli.sh", "--connect", "--command=deploy /tmp/notes.war", seconds=1)
    visitor.get("/notes/", says="<h1>three</h1>")

    product.does("gets a program from the command line on her machine at home")
    product.machine("home", IMAGE, "sleep", "infinity", options=("--network", "ohmyrasp-everyday-outside"))
    product.within("home", "sh", "-c", "cat > /tmp/plans.war", stdin=war("four", "plans"))
    server = product.base.split("//")[1].split(":")[0]
    product.within("home", "/opt/jboss/wildfly/bin/jboss-cli.sh", "--connect", f"--controller={server}:9990", "--user=ann", "--password=Green-cups-1", "--command=deploy /tmp/plans.war", seconds=1)
    visitor.get("/plans/", says="<h1>four</h1>")

    product.does("is told its settings, and shows its log")
    admin.does("add", ("system-property", "company.greeting"), value="O'Brien & Sons: a < b in C:\\Program Files\\x; see ../notes, 50% off -- SELECT the best tea")
    admin.does("add", ("socket-binding-group", "standard-sockets"), ("remote-destination-outbound-socket-binding", "letters"), host="10.213.0.9", port=25)
    admin.does("read-log-file", ("subsystem", "logging"), ("log-file", "server.log"), lines=20, says="WFLYSRV")
    # WildFly deletes its files now, and plans.war has some of the same names.
    admin.does("undeploy", ("deployment", "tea shop.war"))
    visitor.get("/shop/", expect=404)

    product.does("answers programs on other machines, which call it as if it were theirs")
    made = product.compiled(CALLED, "$(find /opt/jboss/wildfly/modules/system/layers/base/jakarta -name 'jakarta.ejb-api*.jar' -o -name 'jakarta.annotation-api*.jar' | tr '\\n' ' ')")
    product.within("", "sh", "-c", "cat > /tmp/tea.war", stdin=product.packed({"WEB-INF/classes/" + name: code for name, code in made.items() if "Call" not in name}))
    product.within("", "/opt/jboss/wildfly/bin/jboss-cli.sh", "--connect", "--command=deploy /tmp/tea.war", seconds=1)
    product.machine("shop", IMAGE, "sleep", "infinity")
    for place, address in (("shop", product.container), ("home", server)):
        for name in ("Teas", "Order", "Call"):
            product.within(place, "sh", "-c", f"mkdir -p /tmp/call/company && cat > /tmp/call/company/{name}.class", stdin=made[f"company/{name}.class"])
        said = product.within(place, "java", "-cp", "/tmp/call:/opt/jboss/wildfly/bin/client/jboss-client.jar", "company.Call", address, seconds=1)
        assert "ordered O'Brien & Sons" in said and "no ''" in said, said[-900:]

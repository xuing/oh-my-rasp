"""Openfire: lets the people of a company chat."""
import base64
import re
import socket
import ssl
import urllib.parse

HELLO = "O'Brien & Sons: a < b, 50% off; SELECT 1 -- ${name} | http://localhost:9090/ ../"
# A plugin of the company, laid out as the guide for developers says.
CODE = {"Greeting.java": """package company;
public class Greeting implements org.jivesoftware.openfire.container.Plugin {
  public void initializePlugin(org.jivesoftware.openfire.container.PluginManager manager, java.io.File directory) {}
  public void destroyPlugin() {}
}
""", "Page.java": """package company;
public class Page extends javax.servlet.http.HttpServlet {
  protected void doGet(javax.servlet.http.HttpServletRequest request, javax.servlet.http.HttpServletResponse response) throws java.io.IOException {
    response.setContentType("text/html;charset=UTF-8");
    response.getWriter().println("<html><head><title>Greeting</title><meta name='pageID' content='greeting'/></head><body>It is " + java.time.LocalDate.now() + "</body></html>");
  }
}
""", "Parting.java": """package company;
public class Parting implements org.jivesoftware.openfire.container.Plugin {
  public void initializePlugin(org.jivesoftware.openfire.container.PluginManager manager, java.io.File directory) {
    org.jivesoftware.util.JiveGlobals.setProperty("company.parting", "Goodbye until " + java.time.LocalDate.now().getYear());
  }
  public void destroyPlugin() {}
}
"""}
PLUGIN = {"plugin.xml": """<?xml version="1.0" encoding="UTF-8"?>
<plugin>
  <class>company.Greeting</class><name>Greeting</name><description>Says hello, and what's new</description><author>O'Brien &amp; Sons</author>
  <version>1.0.0</version><date>2026-12-01</date><minServerVersion>5.0.0</minServerVersion><databaseKey>greeting</databaseKey><databaseVersion>0</databaseVersion>
  <adminconsole><tab id="tab-server"><sidebar id="sidebar-server-settings"><item id="greeting" name="${greeting.title}" url="greeting.jsp" description="${greeting.title}"/></sidebar></tab></adminconsole>
</plugin>
""", "readme.html": "<html><body><h1>Greeting</h1><p>It's open today</p></body></html>\n", "changelog.html": "<html><body><h1>1.0.0</h1></body></html>\n", "i18n/greeting_i18n.properties": "greeting.title=Greeting; it's new\n",
          "database/greeting_postgresql.sql": "INSERT INTO ofVersion (name, version) VALUES ('greeting', 0);\n\nCREATE TABLE ofGreeting (\n  name VARCHAR(64) NOT NULL,\n  text VARCHAR(255),\n  CONSTRAINT ofGreeting_pk PRIMARY KEY (name)\n);\n",
          "web/images/cup.svg": '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><circle cx="8" cy="8" r="6"/></svg>\n', "web/WEB-INF/web.xml": """<?xml version="1.0" encoding="UTF-8"?>
<web-app>
  <servlet><servlet-name>Page</servlet-name><servlet-class>company.Page</servlet-class></servlet>
  <servlet-mapping><servlet-name>Page</servlet-name><url-pattern>/greeting.jsp</url-pattern></servlet-mapping>
</web-app>
"""}
# As a build with Maven makes it: the code is in a library, and there are no pages.
PARTING = """<?xml version="1.0" encoding="UTF-8"?>
<plugin>
  <class>company.Parting</class><name>Parting</name><description>Says goodbye; it's late</description><author>O'Brien &amp; Sons</author>
  <version>1.0.0</version><date>2026-12-01</date><minServerVersion>5.0.0</minServerVersion>
</plugin>
"""


class Chat:
    """A program on somebody's desk that speaks XMPP with the server, encrypted as they all do."""

    def __init__(self, base, name, password):
        self.name = name
        self.line = socket.create_connection((urllib.parse.urlsplit(base).hostname, 5222), timeout=60)
        self.starts("</stream:features>")
        self.asks("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>", "<proceed")
        trusting = ssl.create_default_context()
        trusting.check_hostname, trusting.verify_mode = False, ssl.CERT_NONE
        self.line = trusting.wrap_socket(self.line, server_hostname="company.example")
        self.starts("PLAIN")
        word = base64.b64encode(f"\0{name}\0{password}".encode()).decode()
        self.asks(f"<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>{word}</auth>", "<success")
        self.starts("urn:ietf:params:xml:ns:xmpp-bind")
        self.asks("<iq type='set' id='1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>desk; 1</resource></bind></iq>", "<jid>")

    def starts(self, until):
        self.asks("<?xml version='1.0'?><stream:stream to='company.example' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>", until)

    def asks(self, text, until):
        self.line.sendall(text.encode())
        return self.hears(until)

    def hears(self, until):
        heard = b""
        while until.encode() not in heard:
            more = self.line.recv(65536)
            assert more, f"{self.name} waited for {until} and heard {heard[-600:]}"
            heard += more
        return heard.decode()


def use(product):
    database = product.machine("database", "postgres:18-alpine", env={"POSTGRES_USER": "chat", "POSTGRES_PASSWORD": "company-1", "POSTGRES_DB": "openfire"})
    ldap = product.machine("ldap", "rroemhild/test-openldap:2.1")
    mail = product.mail("mail")
    product.start("ghcr.io/igniterealtime/openfire:v5.1.2", 9090, ready="/setup/index.jsp")
    admin = product.user()

    def fills(page, expect=302, says="", files=None, **values):
        """Sends the form of a page, with the word that is hidden in it."""
        word = re.search(r'name="csrf" value="([^"]+)"', admin.get(page).text)
        return admin.post(page, form={**({"csrf": word.group(1)} if word else {}), **values}, files=files, expect=expect, says=says)

    product.does("sets it up in the browser, with the database of the company")
    # The pool's threads open connections long after the installation, and the database has a private number.
    admin.get("/setup/index.jsp?localeCode=en&save=Continue")
    fills("/setup/setup-host-settings.jsp", domain="company.example", fqdn="chat.company.example", embeddedPort="9090", securePort="9091", encryptionAlgorithm="AES", encryptionKey="", encryptionKey1="", **{"continue": "Continue"})
    goods = {"driver": "org.postgresql.Driver", "username": "chat", "minConnections": "5", "maxConnections": "25", "connectionTimeout": "1.0", "continue": "Continue"}
    fills("/setup/setup-datasource-standard.jsp", serverURL="jdbc:postgresql://database.openfire.example:5432/openfire", password="company-2", expect=200, **goods)
    fills("/setup/setup-datasource-standard.jsp", serverURL=f"jdbc:postgresql://{database}:5432/openfire", password="company-1", **goods)
    for host in (ldap, "ldap.openfire.example"):
        fills("/setup/setup-ldap-server.jsp", expect=200, says="Status: Success", serverType="other", ssl="false", starttls="false", host=host, port="10389", basedn="dc=planetexpress,dc=com", admindn="cn=admin,dc=planetexpress,dc=com", adminpwd="GoodNewsEveryone", connectionpool="true", debug="false",
              referrals="false", aliasreferrals="true", alternatebasedn="", test="Test Settings")
    fills("/setup/setup-profile-settings.jsp", mode="default", **{"continue": "Continue"})
    fills("/setup/setup-admin-settings.jsp", email="admin@example.com", password="admin", newEmail="ann@company.example", newPassword="company-3", newPasswordConfirm="company-3", **{"continue": "Continue"})
    admin.get("/setup/setup-finished.jsp")
    while admin.get("/login.jsp", expect=range(200, 600)).status != 200:
        product.pause(1)

    product.does("lets its administrator in, who mistypes the password first")
    admin = product.user()
    fills("/login.jsp", expect=200, says="Login failed", login="true", url="/index.jsp", username="admin", password="company-4")
    fills("/login.jsp", login="true", url="/index.jsp", username="admin", password="company-3")
    while admin.get("/index.jsp", expect=range(200, 600)).status != 200:
        product.pause(1)  # It is still starting what the set-up chose, and may have forgotten her.
        fills("/login.jsp", login="true", url="/index.jsp", username="admin", password="company-3")
    admin.get("/index.jsp", says="chat.company.example")

    def asks(page, expect=302, says="", **values):
        """The same for a form that the browser sends as an address."""
        word = re.search(r'name="csrf" value="([^"]+)"', admin.get(page).text).group(1)
        return admin.get(f"{page.split('?')[0]}?" + urllib.parse.urlencode({"csrf": word, **values}), expect=expect, says=says)

    product.does("makes accounts, a group and a room")
    for name, full in (("fry", "Philip J. O'Brien"), ("leela", "Leela & Sons <1>")):
        asks("/user-create.jsp", username=name, name=full, email=f"{name}@company.example", password=f"{name}-2026", passwordConfirm=f"{name}-2026", create="Create User")
    fills("/group-create.jsp", name="O'Brien & Sons", description="a < b; 50% off -- today", create="Create Group")
    asks("/muc-room-edit-form.jsp?create=true", save="true", create="true", roomconfig_persistentroom="true", roomName="tea", mucName="conference.company.example", roomconfig_roomname="Tea & more", roomconfig_roomdesc="It's a < b; 50% off", room_topic="${name}",
         roomconfig_maxusers="30", roomconfig_presencebroadcast="true", roomconfig_whois="anyone", roomconfig_allowpm="anyone", roomconfig_publicroom="true", roomconfig_enablelogging="true", Submit="Save Changes")
    admin.get("/user-search.jsp?search=true&username=fry&moreParams=O%27Brien", expect=302)

    product.does("is told where the mail server is, and tries it")
    for host in (mail, "mail.openfire.example"):
        fills("/system-email.jsp", expect=range(200, 303), host=host, port="25", debug="false", server_username="", server_password="", save="Save Changes")
        fills("/system-emailtest.jsp", expect=range(200, 303), **{"from": "chat@company.example", "to": "ann@company.example", "subject": f"From {host}: a < b", "body": HELLO, "test": "Send"})
        product.hears("mail", f"From {host}")

    # Another thread unpacks a plugin while the request waits for it.
    product.does("gets plugins, and settings")

    def installs(name, plugin):
        word = re.search(r"uploadplugin&amp;csrf=(\w+)", admin.get("/plugin-admin.jsp").text).group(1)
        admin.post(f"/plugin-admin.jsp?uploadplugin&csrf={word}", files={"uploadfile": (name, "application/java-archive", plugin)}, expect=302)

    installs("search.jar", product.fetch("/usr/local/openfire/plugins_org/search.jar"))
    while "search" not in admin.get("/plugin-admin.jsp").text:
        product.pause(1)
    made = product.compiled(CODE, "/usr/local/openfire/lib/*.jar", "java -jar /usr/local/openfire/lib/ecj-3.33.0.jar -17")
    parting = {"company/Parting.class": made.pop("company/Parting.class")}
    installs("greeting.jar", product.packed({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", **PLUGIN, **{f"classes/{name}": code for name, code in made.items()}}))
    while "It is 20" not in admin.get("/plugins/greeting/greeting.jsp", expect=(200, 404)).text:
        product.pause(1)
    admin.get("/plugin-admin.jsp", says="Says hello")
    installs("parting.jar", product.packed({"plugin.xml": PARTING, "lib/plugin-parting.jar": product.packed({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", **parting})}))
    while "Goodbye until 20" not in admin.get("/server-properties.jsp?searchName=parting").text:
        product.pause(1)
    assert "ofgreeting" in product.within("database", "psql", "-U", "chat", "-d", "openfire", "-c", "\\dt"), "its table is missing"
    fills("/server-properties.jsp", expect=range(200, 303), action="save", key="company.greeting", value=HELLO, encrypt="false")
    admin.get("/server-properties.jsp?searchName=greeting", says="50% off")
    admin.get("/logviewer.jsp?log=openfire&mode=asc&lines=50", says="openfire.log")

    product.does("passes on what people write to each other")
    fry, leela = Chat(product.base, "fry", "fry-2026"), Chat(product.base, "leela", "leela-2026")
    leela.asks("<presence/>", "<presence")
    product.pause(1)  # Openfire says that she is there a moment too early. What comes before that waits for her next visit.
    said = HELLO.replace("&", "&amp;").replace("<", "&lt;")
    fry.line.sendall(f"<message to='leela@company.example' type='chat' id='it&apos;s 1'><subject>O&apos;Brien</subject><body>{said}</body></message>".encode())
    assert "50% off" in leela.hears("</message>")
    fry.asks("<iq type='set' id='2'><vCard xmlns='vcard-temp'><FN>O&apos;Brien; a &lt; b</FN><URL>http://localhost:9090/me?a=1&amp;b=../</URL></vCard></iq>", "id='2'".replace("'", '"'))
    fry.asks("<iq type='get' id='3' to='conference.company.example'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>", "tea@conference")
    fry.line.sendall(f"<message to='ann@company.example' type='chat'><body>{said}</body></message><message to='admin@company.example' type='chat'><body>{said}</body></message>".encode())
    product.pause(2)
    admin.get("/session-summary.jsp", says="fry")
    fills("/user-message.jsp", expect=range(200, 303), tabs="true", send="true", message=HELLO)
    fry.hears("50% off")

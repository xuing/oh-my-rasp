"""Liferay: the portal of a shop, whose people write its pages, templates and scripts."""
import html
import io
import json
import re
import time
import urllib.parse
import zipfile

SHOP = "O'Brien & Sons"
PANEL = "/group/control_panel/manage"
SERVER, SYSTEM = "com_liferay_server_admin_web_portlet_ServerAdminPortlet", "com_liferay_configuration_admin_web_portlet_SystemSettingsPortlet"
OURS = "com_liferay_configuration_admin_web_portlet_InstanceSettingsPortlet"
LOGIN, JOURNAL = "com_liferay_login_web_portlet_LoginPortlet", "com_liferay_journal_web_portlet_JournalPortlet"
APPS, PIECES = "com_liferay_marketplace_app_manager_web_portlet_MarketplaceAppManagerPortlet", "com_liferay_fragment_web_portlet_FragmentPortlet"

CARD = """<#-- One tea; the text of its price is made here, not by "SELECT" of a list. -->
<#assign price = (Price.getData()?number)!0, words = Words.getData()!"">
<#function kind of><#if (of < 5)><#return "a cheap one"></#if><#return "a fine one"></#function>
<div class="tea" data-it's='${Name.getData()}'>
	<h2>${Name.getData()?html}</h2>
	<p>${kind(price)}: ${price?string["0.00"]} EUR, for two ${(price * 2)?string["0.00"]}</p>
	<#list ["morning", "noon", "evening"] as time><#if time != "noon"><span>${time?cap_first}</span></#if></#list>
	${words}
</div>
"""

SCRIPT = """// Who is here, and what's his mail?
import com.liferay.portal.kernel.service.UserLocalServiceUtil

def people = UserLocalServiceUtil.getUsers(0, 10).findAll { it.emailAddress.endsWith('liferay.com') }
people.sort { it.screenName }.each { one ->
    out.println("${one.screenName} <${one.emailAddress}>")
}
def total = [3, 4.5, 6].sum { it * 2 }
out.println("in all ${total} for O'Brien & Sons")
"""


HOURS = """package shop;
import java.io.IOException;
import java.time.LocalTime;
import javax.portlet.ActionRequest;
import javax.portlet.ActionResponse;
import javax.portlet.GenericPortlet;
import javax.portlet.RenderRequest;
import javax.portlet.RenderResponse;

/** Says when the shop is open, on any page. */
public class Hours extends GenericPortlet {
  private static volatile LocalTime opens = LocalTime.of(9, 0);

  @Override public void processAction(ActionRequest asked, ActionResponse answer) {
    opens = LocalTime.parse(asked.getParameter("opens"));
  }

  @Override protected void doView(RenderRequest asked, RenderResponse answer) throws IOException {
    answer.setContentType("text/html");
    answer.getWriter().println("<p class=\\"hours\\">It's open from " + opens + "</p><form method=\\"post\\" action=\\"" + answer.createActionURL() + "\\"></form>");
  }
}
"""

DOOR = """package shop;
import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/** Greets whoever comes in. */
public class Door extends HttpServlet {
  @Override protected void doGet(HttpServletRequest asked, HttpServletResponse answer) throws IOException {
    answer.setContentType("text/plain;charset=UTF-8");
    answer.getWriter().println("Come in, " + asked.getParameter("who"));
  }
}
"""

PIECE = """<div class="tea">
	<h3 data-lfr-editable-id="say" data-lfr-editable-type="rich-text">What's new?</h3>
	[#assign many = configuration.cups?number]
	[#list 1..many as cup]<p class="cup-${cup}">cup number ${cup}[#if cup == many], and that's all[/#if]</p>[/#list]
	[#if themeDisplay.isSignedIn()]<a href="/c/portal/logout">It's enough</a>[/#if]
</div>
"""

MANIFEST = """Manifest-Version: 1.0
Bundle-ManifestVersion: 2
Bundle-Name: Shop hours
Bundle-SymbolicName: shop.hours
Bundle-Version: 1.0.0
Import-Package: javax.portlet;version="[2.0,4)",javax.servlet;version="[3.0,5)",javax.servlet.http;version="[3.0,5)"
Service-Component: OSGI-INF/shop.Hours.xml,OSGI-INF/shop.Door.xml
Require-Capability: osgi.extender;filter:="(&(osgi.extender=osgi.component)(version>=1.3.0)(!(version>=2.0.0)))"
"""

HOURS_ARE = {"javax.portlet.name": "shop_Hours", "javax.portlet.display-name": "Shop hours", "javax.portlet.init-param.copy-request-parameters": "true", "javax.portlet.security-role-ref": "power-user,user",
             "com.liferay.portlet.display-category": "category.tools", "com.liferay.portlet.instanceable": "false", "com.liferay.portlet.add-default-resource": "true"}
DOOR_IS = {"osgi.http.whiteboard.servlet.name": "shop.Door", "osgi.http.whiteboard.servlet.pattern": "/shop/door/*", "osgi.http.whiteboard.context.path": "/shop"}


def component(name, service, properties):
    lines = "".join(f'<property name="{key}" type="String" value="{value}"/>' for key, value in properties.items())
    return f'<?xml version="1.0" encoding="UTF-8"?>\n<scr:component xmlns:scr="http://www.osgi.org/xmlns/scr/v1.3.0" name="{name}">{lines}<service><provide interface="{service}"/></service><implementation class="{name}"/></scr:component>'


def setting(name):
    """The name of a line of portal-ext.properties as the image takes it from the environment."""
    return "LIFERAY_" + re.sub(r"[A-Z]", lambda c: f"_UPPERCASE{c[0]}_", name).replace(".", "_PERIOD_").replace("-", "_MINUS_").upper()


def link(portlet, action="", *, page="/web/guest/home", phase=0, **asked):
    """The address of a portlet, as a link or a form of the portal's pages has it."""
    whole = {"p_p_id": portlet, "p_p_lifecycle": 1 if action else phase, "p_p_state": "maximized", "p_p_mode": "view"}
    return page + "?" + urllib.parse.urlencode(whole | named(portlet, **({"javax.portlet.action": action} if action else {}), **asked))


def named(portlet, **values):
    return {f"_{portlet}_{name}": value for name, value in values.items()}


def token(user):
    """What the script of each page sends with a form, so that no other site can send it."""
    return re.search(r"Liferay\.authToken = '([^']+)'", user.get("/web/guest/home").text)[1]


def act(user, portlet, action, *, page=PANEL, asked=None, files=None, says="", **form):
    """Sends a form of the portal and returns the page that follows."""
    to = link(portlet, action, page=page, **(asked or {})) + "&p_auth=" + token(user)
    answer = user.post(to, **({"files": {**named(portlet, **form), **named(portlet, **files)}} if files else {"form": named(portlet, **form)}), expect=(200, 302))
    while answer.status == 302:
        answer = user.get(answer.headers["Location"], expect=(200, 302))
    wrong = re.search(r'alert-danger" role="alert">.*?</strong>(.*?)</div>', answer.text, re.S)
    assert says in html.unescape(answer.text) and not (wrong and wrong[1].strip()), (action, wrong and wrong[1].strip(), re.sub(r"<[^>]+>|\s+", " ", answer.text)[-600:])
    return answer.text


def sign_in(user, name, word):
    act(user, LOGIN, "/login/login", page="/web/guest/home", asked={"mvcRenderCommandName": "/login/login"}, saveLastPath="false", redirect="", doActionAfterLogin="false", login=name, password=word, checkboxNames="rememberMe")


def is_in(user):
    return "isSignedIn: function () {\n\t\t\t\treturn true" in user.get("/web/guest/home").text


def done(product, script, path):
    """Waits until the portal has done something that it does behind its user's back."""
    for _ in range(60):
        task = script.get(path).json()
        if task["executeStatus"] in ("COMPLETED", "FAILED"):
            break
        product.pause(1)
    assert task["executeStatus"] == "COMPLETED", task


def fields(node):
    """The fields of a form that the page describes in JSON."""
    if isinstance(node, dict) and "fieldName" in node and "name" in node:
        yield node
    for part in node.values() if isinstance(node, dict) else node if isinstance(node, list) else []:
        yield from fields(part)


def set_up(ann, pid, portlet=SYSTEM, **changes):
    """Changes some fields in a form of the settings and saves it."""
    where = link(portlet, page=PANEL, mvcRenderCommandName="/configuration_admin/edit_configuration", factoryPid=pid, pid=pid)
    page = ann.get(where).text
    form = {}
    for each in fields(json.JSONDecoder().raw_decode(page[page.index('"pages":') + 8:])[0]):
        value = changes.get(each["fieldName"], each.get("value"))
        if each["type"] != "checkbox" or value:
            form[each["name"]] = json.dumps(value) if isinstance(value, list) else str(value).lower() if isinstance(value, bool) else value
    ann.post(html.unescape(re.search(r'<form action="([^"]*bind_configuration[^"]*)"', page)[1]), form=form | named(portlet, redirect=ann.base + where, factoryPid=pid, pid=pid), expect=302)


def use(product):
    product.machine("database", "postgres:18-alpine", env={"POSTGRES_DB": "liferay", "POSTGRES_USER": "shop", "POSTGRES_PASSWORD": "sh0p"})
    settings = {"jdbc.default.driverClassName": "org.postgresql.Driver", "jdbc.default.url": "jdbc:postgresql://database.liferay.example:5432/liferay", "jdbc.default.username": "shop",
                "jdbc.default.password": "sh0p", "setup.wizard.enabled": "false", "terms.of.use.required": "false", "users.reminder.queries.enabled": "false", "passwords.default.policy.change.required": "false",
                "virtual.hosts.valid.hosts": "*", "captcha.enforce.disabled": "true", "admin.email.from.name": SHOP, "admin.email.from.address": "shop@liferay.com",
                "feature.flag.LPS-178052": "true"}
    product.mail("post")
    stock = product.site("stock", '{"it is": "noted"}')
    directory = product.machine("directory", "rroemhild/test-openldap:2.1")
    product.within("database", "psql", "-h", "127.0.0.1", "-U", "shop", "-d", "liferay", "-c", "select 1")
    product.start("liferay/portal:7.4.3.132-ga132", 8080, ready="/c/portal/layout", status=(200, 302), seconds=900, env={setting(name): value for name, value in settings.items()} | {"LIFERAY_JVM_OPTS": "-Xms2g -Xmx3g"})
    ann, cleo, guest = product.user(), product.user(), product.user()
    script = product.program("test@liferay.com:test")
    delivery = "/o/headless-delivery/v1.0"

    product.does("lets people in")
    try:
        sign_in(ann, "test@liferay.com", "it's wrong")
    except AssertionError as no:
        assert "Authentication failed" in str(no), no
    assert not is_in(ann)
    sign_in(ann, "test@liferay.com", "test")
    assert is_in(ann)
    set_up(ann, "com.liferay.captcha.configuration.CaptchaConfiguration", maxChallenges="-1")
    act(ann, SERVER, "/server_admin/edit_server", cmd="updateMail", tabs1="mail", redirect=ann.base + link(SERVER, page=PANEL, tabs1="mail"), preferencesCompanyId=0, popServerNotificationsEnabled="false",
        smtpHost="post.liferay.example", smtpPort=25, smtpSecure="false", smtpStartTLSEnable="false", smtpUser="", smtpPassword="", advancedProperties="mail.smtp.localhost=shop")
    person = {"alternateName": "cleo", "emailAddress": "cleo@liferay.com", "givenName": "Cleo", "familyName": "O'Brien", "jobTitle": "sells <b>tea</b> & more; since 9 a.m.", "password": "cl30-Pass!"}
    number = script.post("/o/headless-admin-user/v1.0/user-accounts", data=person).json()["id"]
    site = script.get("/o/headless-admin-user/v1.0/sites/by-friendly-url-path/guest").json()["id"]
    script.post("/api/jsonws/invoke", form={"cmd": json.dumps({"/user/add-group-users": {"groupId": site, "userIds": [number]}})})
    sign_in(cleo, "cleo@liferay.com", "cl30-Pass!")
    assert is_in(cleo)
    code = re.search(r"verification code is ([\w-]+)", product.hears("post", "verification code"))[1]
    cleo.post("/c/portal/verify_email_address", form={"p_auth": token(cleo), "cmd": "update", "referer": "/c", "ticketKey": code}, expect=(200, 302))
    cleo.get("/c", expect=302)
    cleo.get("/c/portal/logout")
    assert not is_in(cleo)
    sign_in(cleo, "cleo@liferay.com", "cl30-Pass!")
    script.get("/o/headless-admin-user/v1.0/user-accounts?" + urllib.parse.urlencode({"search": "O'Brien", "sort": "familyName:desc", "filter": "givenName eq 'Cleo'"}), says="sells <b>tea</b> & more")
    product.program("test@liferay.com:wrong").get("/o/headless-admin-user/v1.0/my-user-account", expect=(401, 403))

    product.does("lays out what it sells with a template of its own")
    kinds = {"Name": "text", "Price": "numeric", "Words": "rich_text"}
    laid = [{"dataLayoutColumns": [{"columnSize": 12, "fieldNames": [name]}]} for name in kinds]
    structure = script.post(f"/o/data-engine/v2.0/sites/{site}/data-definitions/by-content-type/journal", data={
        "availableLanguageIds": ["en_US"], "defaultLanguageId": "en_US", "name": {"en_US": f"Tea of {SHOP}"}, "storageType": "default",
        "dataDefinitionFields": [{"name": name, "fieldType": kind, "label": {"en_US": name}, "localizable": True, "indexable": True, "indexType": "keyword", "customProperties": {"fieldReference": name, "dataType": "double" if kind == "numeric" else "string"}} for name, kind in kinds.items()],
        "defaultDataLayout": {"name": {"en_US": "Tea"}, "paginationMode": "single-page", "dataLayoutPages": [{"title": {"en_US": ""}, "description": {"en_US": ""}, "dataLayoutRows": laid}]}}).json()["id"]
    act(ann, JOURNAL, "/journal/add_ddm_template", page="/group/guest/~/control_panel/manage", asked={"mvcPath": "/edit_ddm_template.jsp"}, files={"scriptContent": ("scriptContent", "application/octet-stream", CARD.encode())},
        redirect="", ddmTemplateId=0, groupId=site, classPK=structure, saveAndContinue="false", name_en_US="The card", name="The card", description="It's for a < b & c", language="ftl", cacheable="false", smallImageSource="none")
    template = next(each["id"] for each in script.get(f"{delivery}/sites/{site}/content-templates").json()["items"] if each["contentStructureId"] == structure)
    script.get(f"{delivery}/sites/{site}/content-templates/{template}", says="time?cap_first")
    teas = {"Earl Grey": (4.5, "<p>It's <b>black</b>: 50% off; today only</p>"), "Sencha, \"first\" & best": (12, "<p>From C:\\Program Files\\x or ../shop, for ${name}. Select it from our list, where a < b.</p>")}
    articles = {}
    for name, (price, words) in teas.items():
        values = {"Name": name, "Price": str(price), "Words": words}
        articles[name] = script.post(f"{delivery}/sites/{site}/structured-contents", data={"title": f"{name}; it's {SHOP}", "contentStructureId": structure, "viewableBy": "Anyone",
                                     "contentFields": [{"name": each, "contentFieldValue": {"data": value}} for each, value in values.items()]}).json()["id"]
    shown = script.get(f"{delivery}/structured-contents/{articles['Earl Grey']}/rendered-content/{template}").text
    assert "a cheap one: 4.50 EUR, for two 9.00" in shown and "<span>Evening</span>" in shown and "noon" not in shown, shown
    script.get(f"{delivery}/structured-contents/{articles[list(teas)[1]]}/rendered-content/{template}", says="a fine one: 12.00 EUR")
    found = script.get(f"{delivery}/sites/{site}/structured-contents?" + urllib.parse.urlencode({"search": "O'Brien", "sort": "title:desc", "pageSize": 1, "page": 2})).json()
    assert found["totalCount"] > 1 and len(found["items"]) == 1, found
    number = re.search(r'ddmTemplateId=(\d+)[^>]*>The card</a>', ann.get(link(JOURNAL, page="/group/guest/~/control_panel/manage", mvcPath="/view_ddm_templates.jsp", classPK=structure)).text)[1]
    act(ann, JOURNAL, "/journal/update_ddm_template", page="/group/guest/~/control_panel/manage", asked={"mvcPath": "/edit_ddm_template.jsp"}, files={"scriptContent": ("scriptContent", "application/octet-stream", CARD.replace("a fine one", "one for the Queen").encode())},
        redirect="", ddmTemplateId=number, groupId=site, classPK=structure, saveAndContinue="false", name_en_US="The card", name="The card", description="", language="ftl", cacheable="false", smallImageSource="none")
    script.get(f"{delivery}/structured-contents/{articles[list(teas)[1]]}/rendered-content/{template}", says="one for the Queen: 12.00 EUR")

    product.does("keeps its papers")
    words = "It's our list of teas: 50% off; today only.\nSELECT one from C:\\Program Files\\x or ../shop where a < b, for ${name}.\n"
    papers = {"O'Brien & Sons; 50% off (1).txt": ("text/plain", words.encode()), "prices.csv": ("text/csv", b'name,price\r\n"O\'Brien & Sons; best",4.5\r\n'),
              "it's the shop.html": ("text/html", b"<html><script>alert('tea')</script><p>It's a <b>page</b>.</p></html>"), "all of it.zip": ("application/zip", product.packed({"doc/list.txt": words, "it's.txt": "tea"}))}
    folder = script.post(f"{delivery}/sites/{site}/document-folders", data={"name": f"For {SHOP}", "description": "../shop, a < b", "viewableBy": "Anyone"}).json()["id"]
    kept = {}
    for name, (kind, content) in papers.items():
        document = script.post(f"{delivery}/document-folders/{folder}/documents", files={"document": json.dumps({"title": name, "description": "Select it from our list; it's <b>new</b>", "viewableBy": "Anyone"}), "file": (name, kind, content)}).json()
        kept[name] = document["id"]
        assert ann.get(document["contentUrl"]).body == content, name
    first = next(iter(papers))
    changed = script.put(f"{delivery}/documents/{kept[first]}", files={"document": json.dumps({"title": first}), "file": (first, "text/plain", words.encode() + b"And Oolong.\n")}).json()
    assert cleo.get(changed["contentUrl"]).text.endswith("And Oolong.\n")
    script.get(f"{delivery}/document-folders/{folder}/documents?" + urllib.parse.urlencode({"filter": "title eq 'prices.csv'", "sort": "title:asc", "pageSize": 2}), says="prices.csv")
    script.get(f"{delivery}/sites/{site}/documents?" + urllib.parse.urlencode({"flatten": "true", "search": "50% off; today only"}), says="50% off (1).txt")
    shelf = "/webdav/guest/document_library"
    note = shelf + "/" + urllib.parse.quote("it's from my desk & more.txt")
    ann.ask("PROPFIND", shelf, headers={"Depth": "1"}, expect=207, says="For%20O")
    ann.put(note, data=words.encode(), headers={"Content-Type": "text/plain"}, expect=(201, 204))
    assert ann.get(note).text == words

    product.does("lets people talk")
    blog = script.post(f"{delivery}/sites/{site}/blog-postings", data={"headline": f"{SHOP}: 50% off; today only", "description": "a < b", "viewableBy": "Anyone", "keywords": ["tea", "new this year"],
                       "articleBody": "<h2>It's <em>new</em></h2><p>Select your tea from our list; see <a href=\"/web/guest/search?q=tea&amp;sort=a\">here</a>, or C:\\Program Files\\x and ../shop for ${name}.</p>"}).json()["id"]
    by_mail = product.program("cleo@liferay.com:cl30-Pass!")
    remark = by_mail.post(f"{delivery}/blog-postings/{blog}/comments", data={"text": "<p>It's good; isn't it? <b>O'Brien</b> &amp; Sons <img src=\"/image/tea.png\" alt=\"tea\"></p>"}).json()["id"]
    script.post(f"{delivery}/comments/{remark}/comments", data={"text": "<p>Yes, 'tis; drop it into the table</p>"})
    script.put(f"{delivery}/blog-postings/{blog}/my-rating", data={"ratingValue": 1})
    guest.get(f"/web/guest/search?{urllib.parse.urlencode({'q': SHOP + ' 50% off'})}")
    thread = by_mail.post(f"{delivery}/sites/{site}/message-board-threads", data={"headline": "Where's my \"tea\"?", "articleBody": "[b]It's[/b] late; [url=http://www.example.org/?a=1&b=2]see here[/url] [code]select * from tea where name = 'Earl'[/code]", "encodingFormat": "bbcode", "threadType": "Urgent", "viewableBy": "Anyone"}).json()["id"]
    script.post(f"{delivery}/message-board-threads/{thread}/message-board-messages", data={"headline": "It's on its way", "articleBody": "<p>From us; {{tomorrow}} $total</p>", "encodingFormat": "html"})
    wiki = script.post(f"{delivery}/sites/{site}/wiki-nodes", data={"name": "How to", "description": "it's ours", "viewableBy": "Anyone"}).json()["id"]
    script.post(f"{delivery}/wiki-nodes/{wiki}/wiki-pages", data={"headline": "Brew it", "content": "== It's easy ==\n* Boil; wait\n* {{{ sh -c 'date' }}} is no tea\n[[Brew it|here]] **bold** //../shop//", "encodingFormat": "creole", "viewableBy": "Anyone"})
    script.get(f"{delivery}/wiki-nodes/{wiki}/wiki-pages?search=easy", says="Brew it")

    product.does("runs its administrator's scripts")
    ann.get(link(SYSTEM, page=PANEL, phase=2) + "&p_p_cacheability=cacheLevelPage&p_p_resource_id=%2Fsystem_settings%2Fedit_script_management_configuration&" + urllib.parse.urlencode(named(SYSTEM, allowScriptContentToBeExecutedOrIncluded="true")))
    runs = lambda text, says, output="text": act(ann, SERVER, "/server_admin/edit_server", cmd="runScript", redirect=ann.base + link(SERVER, page=PANEL, tabs1="script"), tabs1="script", language="groovy", output=output, script=product.typed(text), says=says)
    runs(SCRIPT, "in all 27.0 for O'Brien & Sons")
    runs("out.println(42)", "42")
    # Finding 125: once the agent refused this one, because what stands between the two tags is code.
    runs("out.println(\"<b>it's ${new Date().year + 1900}</b>\")", f"<b>it's {time.strftime('%Y')}</b>", "html")
    runs("out.println(['sh', '-c', 'echo \"it is $(date +%Y)\"; uname'].execute().text)", f"it is {time.strftime('%Y')}")
    runs("def notes = new File(System.getProperty('java.io.tmpdir'), 'notes.txt')\nnotes.text = \"it's tea\"\nout.println(notes.text.toUpperCase())\nnotes.delete()", "IT'S TEA")

    product.does("takes a module of one's own")
    made = product.compiled({"Hours.java": HOURS, "Door.java": DOOR}, "/opt/liferay/tomcat/lib/servlet-api.jar /opt/liferay/tomcat/webapps/ROOT/WEB-INF/shielded-container-lib/*.jar")
    module = product.packed({"META-INF/MANIFEST.MF": MANIFEST, "OSGI-INF/shop.Hours.xml": component("shop.Hours", "javax.portlet.Portlet", HOURS_ARE), "OSGI-INF/shop.Door.xml": component("shop.Door", "javax.servlet.Servlet", DOOR_IS), **made})
    act(ann, APPS, "installLocalApp", files={"file": ("shop-hours_1.0 (new).jar", "application/java-archive", module)}, mvcPath="/install_local_app.jsp")
    product.wait("/o/shop/door")
    guest.get("/o/shop/door?" + urllib.parse.urlencode({"who": SHOP}), says="Come in, O'Brien & Sons")
    ann.get(link(APPS, page=PANEL, mvcPath="/view_search_results.jsp", keywords="Shop hours"), says="shop.hours")
    made = script.post("/api/jsonws/invoke", form={"cmd": json.dumps({"/layout/add-layout": {"externalReferenceCode": "", "groupId": site, "privateLayout": False, "parentLayoutId": 0, "name": "When's it open?", "title": f"When {SHOP} are here",
                       "description": "a < b", "type": "portlet", "hidden": False, "friendlyURL": "/hours", "serviceContext": {}}})}).json()
    ann.post("/c/portal/update_layout", form={"cmd": "add", "dataType": "JSON", "p_auth": token(ann), "p_l_id": made["plid"], "p_p_id": "shop_Hours", "p_p_col_id": "column-1", "p_p_col_pos": 0, "p_p_isolated": "true"}, says="It's open from 09:00")
    guest.get("/web/guest/hours", says="It's open from 09:00")
    ann.post(html.unescape(re.search(r'<form method="post" action="([^"]*shop_Hours[^"]*)"', ann.get("/web/guest/hours").text)[1]), form={"_shop_Hours_opens": "10:30"}, expect=(200, 302))
    guest.get("/web/guest/hours", says="It's open from 10:30")

    product.does("builds a page of pieces of one's own")
    piece = lambda action, **form: act(ann, PIECES, f"/fragment/{action}", page="/group/guest/~/control_panel/manage", **form)
    piece("edit_fragment_collection", fragmentCollectionId=0, name="Of the shop", description="it's ours")
    shelf = re.findall(r'fragmentCollectionId=(\d+)[^>]*>Of the shop', html.unescape(ann.get(link(PIECES, page="/group/guest/~/control_panel/manage")).text))[-1]
    begun = json.loads(piece("add_fragment_entry", fragmentCollectionId=shelf, name="Tea of the day", type=1))
    entry = re.search(r"fragmentEntryId=(\d+)", urllib.parse.unquote(begun["redirectURL"]))[1]
    texts = {"htmlContent": PIECE, "cssContent": ".tea { color: #333; content: \"it's\"; }", "jsContent": "fragmentElement.title = \"it's \" + configuration.cups;"}
    piece("edit_fragment_entry", fragmentEntryId=entry, name="Tea of the day", status=0, files={name: (name, "application/octet-stream", text.encode()) for name, text in texts.items()},
          configurationContent=json.dumps({"fieldSets": [{"label": "How much", "fields": [{"name": "cups", "label": "Cups", "type": "select", "dataType": "int", "defaultValue": "2", "typeOptions": {"validValues": [{"value": "1"}, {"value": "2"}, {"value": "3"}]}}]}]}))
    piece("publish_fragment_entry", fragmentEntryId=entry)
    script.post(f"{delivery}/sites/{site}/site-pages", data={"title": f"Tea of {SHOP}", "title_i18n": {"en-US": f"Tea of {SHOP}"}, "friendlyUrlPath": "/tea", "friendlyUrlPath_i18n": {"en-US": "/tea"}, "viewableBy": "Anyone", "pageDefinition": {"pageElement": {"type": "Root", "pageElements": [
        {"type": "Fragment", "definition": {"fragment": {"key": "tea-of-the-day", "siteKey": "Guest"}, "fragmentConfig": {"cups": "3"},
         "fragmentFields": [{"id": "say", "value": {"text": {"value_i18n": {"en_US": "It's <em>Oolong</em>; 50% off, a &lt; b"}}}}]}}]}}})
    shown = guest.get("/web/guest/tea", says="cup number 3, and that's all").text
    assert "<em>Oolong</em>; 50% off" in shown and "It's enough" not in shown, shown[-900:]
    ann.get("/web/guest/tea", says="It's enough")

    product.does("keeps orders with rules of one's own")
    kind = lambda name, business, base, **more: {"name": name, "label": {"en_US": name}, "businessType": business, "DBType": base, "type": base, "indexed": business != "Formula", "indexedAsKeyword": False,
                                                 "indexedLanguageId": "en_US" if "Text" in business else "", "required": False, **more}
    order = script.post("/o/object-admin/v1.0/object-definitions", data={"name": "TeaOrder", "label": {"en_US": "Order"}, "pluralLabel": {"en_US": "Orders"}, "scope": "company", "titleObjectFieldName": "who", "active": True, "objectFields": [
        kind("who", "Text", "String", required=True), kind("cups", "Integer", "Integer"), kind("words", "LongText", "Clob"),
        kind("total", "Formula", "String", readOnly="true", objectFieldSettings=[{"name": "output", "value": "Decimal"}, {"name": "script", "value": "cups * 4.5"}])]}).json()["id"]
    for engine, name, rule in (("ddm", "It's too much", "cups <= 100"), ("groovy", "Say who you are", "def bad = ['nobody', \"it's me\"]\ninvalidFields = who.trim().isEmpty() || bad.any { it.equalsIgnoreCase(who) }")):
        script.post(f"/o/object-admin/v1.0/object-definitions/{order}/object-validation-rules", data={"name": {"en_US": name}, "engine": engine, "active": True, "script": rule, "errorLabel": {"en_US": name}, "outputType": "fullValidation"})
    count = "def word = cups > 1 ? 'cups' : 'cup'\nnew URL('http://stock.liferay.example/count?' + word + '=' + cups).text"
    for name, does, asked in (("byName", "webhook", {"url": "http://stock.liferay.example/orders", "secret": "it's ours"}), ("byNumber", "webhook", {"url": f"http://{stock}/numbered", "secret": ""}), ("count", "groovy", {"script": count})):
        script.post(f"/o/object-admin/v1.0/object-definitions/{order}/object-actions", data={"name": name, "label": {"en_US": name}, "active": True, "objectActionExecutorKey": does, "objectActionTriggerKey": "onAfterAdd",
                                                                                             "conditionExpression": "cups > 1", "parameters": asked})
    script.post(f"/o/object-admin/v1.0/object-definitions/{order}/publish")
    placed = script.post("/o/c/teaorders", data={"who": SHOP, "cups": 3, "words": "50% off; today only, a < b; see C:\\Program Files\\x or ../shop for ${name}. Select it from our list <b>now</b>"}).json()
    assert placed["total"] == 13.5, placed
    for heard in ("POST /orders", "POST /numbered", "GET /count?cups=3"):
        product.hears("stock", heard)
    script.post("/o/c/teaorders", data={"who": "nobody", "cups": 1}, expect=400, says="Say who you are")
    script.post("/o/c/teaorders", data={"who": "Ann", "cups": 101}, expect=400, says="It's too much")
    script.get("/o/c/teaorders?" + urllib.parse.urlencode({"filter": "cups gt 2 and contains(who, 'Brien')", "sort": "cups:desc", "search": "today"}), says=SHOP)

    product.does("asks the company's directory")
    there = {"principal": "cn=admin,dc=planetexpress,dc=com", "credentials": "GoodNewsEveryone", "baseDN": "dc=planetexpress,dc=com", "ldapServerId": 0}
    people = {"importUserSearchFilter": "(&(objectClass=inetOrgPerson)(!(uid=zoidberg)))", "userMappingEmailAddress": "mail", "userMappingFirstName": "givenName", "userMappingLastName": "sn", "userMappingFullName": "cn", "userMappingScreenName": "uid",
              "userMappingPassword": "userPassword", "userMappingGroup": "", "userMappingJobTitle": "title", "userMappingPortrait": "", "userMappingStatus": "", "userMappingUuid": ""}
    groups = {"importGroupSearchFilter": "(objectClass=Group)", "groupMappingDescription": "description", "groupMappingGroupName": "cn", "groupMappingUser": "member"}
    for host in ("directory.liferay.example", directory):
        for test, asked, says in (("connection", {}, "successfully connected"), ("users", people, "Amy"), ("groups", groups, "ship_crew")):
            where = link(OURS, page=PANEL, mvcRenderCommandName=f"/portal_settings_authentication_ldap/test_ldap_{test}").replace("maximized", "exclusive")
            ann.post(where, form={"p_auth": token(ann), **named(OURS, baseProviderURL=f"ldap://{host}:10389", **there, **asked)}, says=says)
    kept = {"serverName": f"{SHOP} & more", "clockSkew": "0", "baseProviderURL": "ldap://directory.liferay.example:10389", "baseDN": there["baseDN"], "securityPrincipal": there["principal"], "securityCredential": there["credentials"],
            "authSearchFilter": "(mail=@email_address@)", "userSearchFilter": people["importUserSearchFilter"], "ignoreUserSearchFilterForAuth": "true", "userMappings": "emailAddress=mail,firstName=givenName,lastName=sn,password=userPassword,screenName=uid",
            "groupSearchFilter": groups["importGroupSearchFilter"], "groupMappings": "groupName=cn,user=member,description=description", "contactMappings": "", "contactCustomMappings": "", "userCustomMappings": "", "userIgnoreAttributes": "",
            "usersDN": "ou=people,dc=planetexpress,dc=com", "userDefaultObjectClasses": "top,person,inetOrgPerson", "groupsDN": "ou=people,dc=planetexpress,dc=com", "groupDefaultObjectClasses": "top,Group"}
    act(ann, OURS, "/portal_settings_authentication_ldap/edit_ldap_server", cmd="add", redirect="", ldapServerId=0, **{f"ldap--{name}--": value for name, value in kept.items()})
    act(ann, OURS, "/portal_settings_authentication_ldap/ldap_form", cmd="CMD_UPDATE_AUTH", redirect="", **{"ldap--enabled--": "true", "ldap--required--": "false", "ldap--passwordPolicyEnabled--": "false", "ldap--method--": "bind", "ldap--passwordEncryptionAlgorithm--": "NONE"})
    fry = product.user()
    sign_in(fry, "fry@planetexpress.com", "fry")
    assert is_in(fry)

    product.does("hands out what it holds and takes it in again")
    batch = "/o/headless-batch-engine/v1.0"
    task = script.post(f"{batch}/export-task/com.liferay.headless.admin.user.dto.v1_0.UserAccount/CSV?" + urllib.parse.urlencode({"fieldNames": "alternateName,emailAddress,familyName,jobTitle"})).json()["id"]
    done(product, script, f"{batch}/export-task/{task}")
    out = script.get(f"{batch}/export-task/{task}/content").body
    with zipfile.ZipFile(io.BytesIO(out)) as whole:
        assert b"cleo@liferay.com" in whole.read(whole.namelist()[0])
    more = b"who,cups,words\r\n\"O'Brien; Sons\",2,\"It's a < b, 50% off; today only\"\r\nJoe,4,\"Select one from ../list\"\r\n"
    task = script.post(f"{batch}/import-task/com.liferay.object.rest.dto.v1_0.ObjectEntry?" + urllib.parse.urlencode({"taskItemDelegateName": "C_TeaOrder", "fieldNameMapping": "who=who,cups=cups,words=words"}), files={"file": ("more.csv", "text/csv", more)}).json()["id"]
    done(product, script, f"{batch}/import-task/{task}")
    script.get("/o/c/teaorders?" + urllib.parse.urlencode({"filter": "who eq 'Joe'"}), says="Select one from ../list")

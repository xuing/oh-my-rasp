"""XWiki: people write pages, some of them with scripts and questions to the wiki in them.

The wizard may also fetch the publisher's own pages. That takes ten minutes, so the wiki begins empty here.
"""
import re
from urllib.parse import quote, urlencode

PAGE = """= Tea of O'Brien & Sons =
{{velocity}}
#set ($name = $!request.name)
Hello $escapetool.xml($name), #set ($sum = 1 + 1)$sum of us sell tea.
#foreach ($each in $services.query.xwql("where doc.space = :space order by doc.date desc").bindValue("space", "Tea").setLimit(5).execute())
* [[$each]] #if ($foreach.count > 3)much#{else}little#end

#end
{{/velocity}}

{{groovy}}
def name = "it's ${1 + 1} o'clock"
println name.toUpperCase() + new Date().format('yyyy')
{{/groovy}}

{{html}}<p onclick="this.textContent = 'thanks'">Click <b>here</b></p>{{/html}}

|=Name|=Size
|O'Brien's tea|< 5; 50% off -- ${1+1} #{x} | SELECT 1
"""

# Most pages that are little programs begin with the first of them, so with a brace.
PROGRAM = """{{velocity}}
#set ($link = "$doc.getURL('view')?name=Ann&cups=2")
#set ($hello = "It's $escapetool.xml($doc.fullName)")
$hello, [[once more>>url:$link]]
{{/velocity}}

{{groovy}}
def found = services.query.xwql("where doc.space = 'Tea'").execute()
println "${found.size()} pages, it's ${new Date().format('yyyy')}"
{{/groovy}}
"""


def use(product):
    database = product.machine("database", "postgres:18-alpine", env={"POSTGRES_USER": "wiki", "POSTGRES_PASSWORD": "company-1", "POSTGRES_DB": "xwiki", "POSTGRES_INITDB_ARGS": "--encoding=UTF8 --locale-provider=builtin --locale=C.UTF-8"})
    # It answers 202 until its tables are there.
    product.start("xwiki:18.4.10-postgres-tomcat", 8080, ready="/bin/view/Main/", status=302, seconds=300, env={"DB_USER": "wiki", "DB_PASSWORD": "company-1", "DB_DATABASE": "xwiki", "DB_HOST": database})
    admin = product.user()

    def word(user):
        """Each form holds a word that only the wiki's own pages know. The first page is not written yet."""
        return re.search(r'data-xwiki-form-token="([^"]+)"', user.get("/bin/view/Main/", expect=404).text).group(1)

    product.does("is set up")
    wizard = "/bin/distribution/XWiki/Distribution?xredirect=%2Fbin%2Fview%2FMain%2F"
    admin.get(wizard + "&action=COMPLETE_STEP", expect=302)
    admin.post(wizard, form={"register_first_name": "Ann", "register_last_name": "O'Lee", "xwikiname": "AnnLee", "register_password": "Green-cups-2026", "register2_password": "Green-cups-2026", "register_email": "ann@company.example"}, expect=302)
    admin.get(wizard, says="You are connected with user")
    admin.get(wizard + "&action=COMPLETE_STEP", expect=302)
    admin.post(wizard, form={"noFlavor": "Let the wiki be empty"}, expect=(200, 302))
    for _ in range(4):
        admin.get(wizard + "&action=COMPLETE_STEP", expect=(200, 302))

    product.does("lets its administrator in, who mistypes the password first")
    admin = product.user()
    for password, status in (("Green-cups-2025", (401, 403)), ("Green-cups-2026", 302)):
        form = admin.get("/bin/login/XWiki/XWikiLogin", expect=401).text
        admin.post("/bin/loginsubmit/XWiki/XWikiLogin", form={"j_username": "AnnLee", "j_password": password, "form_token": re.search(r'name="form_token" value="([^"]+)"', form).group(1)}, expect=status)

    product.does("gets a page with scripts in it")
    # Her page asks the wiki something, and the wiki puts the beginning of the statement in front of that.
    admin.post("/bin/preview/Tea/WebHome", form={"form_token": word(admin), "title": "Tea & cups", "content": product.typed(PAGE), "syntaxId": "xwiki/2.1", "action_preview": "Preview"}, says="IT'S 2 O'CLOCK")
    admin.post("/bin/save/Tea/WebHome", form={"form_token": word(admin), "title": "Tea & cups", "content": product.typed(PAGE), "syntaxId": "xwiki/2.1", "comment": "It's a < b", "action_save": "Save & View", "xredirect": ""}, expect=302)
    # The texts in quotes in these scripts hold calls.
    form = {"form_token": word(admin), "title": "Its programs", "content": product.typed(PROGRAM), "syntaxId": "xwiki/2.1"}
    admin.post("/bin/preview/Tea/Program", form={**form, "action_preview": "Preview"}, says="pages, it's 20")
    admin.post("/bin/save/Tea/Program", form={**form, "comment": "", "action_save": "Save & View", "xredirect": ""}, expect=302)
    page = b"<page xmlns='http://www.xwiki.org'><title>It's a program</title><syntax>xwiki/2.1</syntax><content>{{velocity}}$xwiki.version{{/velocity}} a &lt; b; SELECT 1 -- x</content></page>"
    admin.put("/rest/wikis/xwiki/spaces/Tea/pages/Cups", data=page, headers={"Content-Type": "application/xml", "XWiki-Form-Token": word(admin)}, says="It's a program")

    product.does("shows it to guests")
    guest = product.user()
    for name in ("O'Brien", "a < b; 50% off -- ${1+1} #{x}", "<b>Ann</b>", "$xwiki.version #set ($a = 1)", "count(*) is slow, or 1 = 1"):
        guest.get("/bin/view/Tea/?" + urlencode({"name": name}), says="2 of us sell tea")
    guest.get("/bin/view/Tea/Cups", says="18.4")
    guest.get("/bin/view/Tea/Program?name=Leela", says="pages, it's 20")
    guest.get("/bin/view/Tea/It's%20not%20here%3C5", expect=404)
    guest.get("/bin/get/Tea/WebHome?outputSyntax=plain", says="IT'S 2 O'CLOCK")

    product.does("keeps files and remarks of its readers")
    admin.post("/bin/upload/Tea/WebHome", files={"form_token": word(admin), "xredirect": "/bin/view/Tea/", "filepath": ("O'Brien's list.txt", "text/plain", b"tea; it's < 5 | 50%\n../a\n")}, expect=302)
    guest.get("/bin/download/Tea/WebHome/" + quote("O'Brien's list.txt"), says="it's < 5")
    admin.post("/bin/objectadd/Tea/WebHome", form={"form_token": word(admin), "classname": "XWiki.XWikiComments", "XWiki.XWikiComments_author": "XWiki.AnnLee", "xredirect": "/bin/view/Tea/",
                                                   "XWiki.XWikiComments_comment": "It's a < b; ${1+1} {{velocity}}$xwiki{{/velocity}} count(*) is slow, or 1 = 1"}, expect=302)
    guest.get("/rest/wikis/xwiki/spaces/Tea/pages/WebHome/objects/XWiki.XWikiComments/0", says="count(*) is slow")
    guest.get("/rest/wikis/xwiki/spaces/Tea/pages/WebHome/history", says="It's a &lt; b")

    product.does("is exported and brought back")
    packed = admin.post("/bin/export/Tea/WebHome", form={"form_token": word(admin), "format": "xar", "name": "tea & cups", "pages": "xwiki:Tea.%"}).body
    admin.post("/bin/upload/XWiki/XWikiPreferences", files={"form_token": word(admin), "xredirect": "/bin/view/Tea/", "filepath": ("tea.xar", "application/octet-stream", packed)}, expect=302)
    admin.post("/bin/import/XWiki/XWikiPreferences", form={"form_token": word(admin), "action": "import", "name": "tea.xar", "historyStrategy": "add", "importAsBackup": "true", "pages": "Tea.WebHome:", "language_Tea.WebHome:": ""})
    guest.get("/bin/view/Tea/?name=Ann", says="Hello Ann")

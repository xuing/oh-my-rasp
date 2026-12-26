"""SonarQube: reads the company's programs and says what is wrong with them."""
import json

SHOP = """import sqlite3, subprocess

def find(name):
    \"\"\"What O'Brien & Sons sell: a < b, 50% off; today only.\"\"\"
    base = sqlite3.connect("shop.db")
    return base.execute("SELECT name FROM goods WHERE name = '" + name + "'").fetchall()

def today():
    if 1 == 1:
        return subprocess.check_output("date +%Y; echo ${USER}", shell=True)
    return None
"""
PAGE = "<html><head><title>O'Brien</title></head><body><img src='tea.png'><script>var a = 1 < 2; document.title = a</script></body></html>"
STRONG = "Green-cups-2026"


def login(product, name, password, expect=200):
    user = product.user()
    user.post("/api/authentication/login", form={"login": name, "password": password}, expect=expect)
    if expect == 200:
        user.headers["X-XSRF-TOKEN"] = next(cookie.value for cookie in user.cookies if cookie.name == "XSRF-TOKEN")
    return user


def use(product):
    ldap = product.machine("ldap", "rroemhild/test-openldap:2.1")
    mail = product.mail("mail")
    git = product.site("git", {"/api/v4/projects": '[{"id": 1, "name": "shop"}]', "/api/v4/user": '{"id": 1, "username": "ann", "name": "Ann"}', "/api/v4/markdown": '{"html": "<p>test</p>"}', "/hook": "{}"})
    product.start("sonarqube:26.12.0.136340-community", 9000, java="SONAR_WEB_JAVAADDITIONALOPTS", ready="/api/system/status",
                  # It does not start on a disk that is nine tenths full.
                  options=("--tmpfs=/opt/sonarqube/data:mode=1777,size=2g",), env={
        "SONAR_SECURITY_REALM": "LDAP", "LDAP_URL": f"ldap://{ldap}:10389", "LDAP_BINDDN": "cn=admin,dc=planetexpress,dc=com", "LDAP_BINDPASSWORD": "GoodNewsEveryone", "LDAP_USER_BASEDN": "ou=people,dc=planetexpress,dc=com",
        "LDAP_USER_REQUEST": "(&(objectClass=inetOrgPerson)(uid={login}))", "LDAP_GROUP_BASEDN": "ou=people,dc=planetexpress,dc=com", "LDAP_GROUP_REQUEST": "(&(objectClass=Group)(member={dn}))"})
    while '"UP"' not in product.user().get("/api/system/status").text:
        product.pause(2)

    product.does("lets its administrator in, who mistypes the password first and takes another one")
    login(product, "admin", "admim", expect=401)
    login(product, "admin", "admin").post("/api/users/change_password", form={"login": "admin", "previousPassword": "admin", "password": STRONG})
    admin = login(product, "admin", STRONG)
    admin.get("/api/users/current", says="Administrator")

    product.does("says something on its first page, and sends mail")
    admin.post("/api/settings/set", form={"key": "sonar.login.message", "value": "O'Brien & Sons: a < b, 50% off; <b>today</b> only, ${name}"})
    admin.post("/api/settings/set", form={"key": "sonar.login.displayMessage", "value": "true"})
    for host in (mail, "mail.sonarqube.example"):
        known = admin.get("/api/v2/system/email-configurations").json()["emailConfigurations"]
        settings = {"host": host, "port": "25", "securityProtocol": "NONE", "fromAddress": "sonar@company.example", "fromName": "O'Brien & Sons", "subjectPrefix": "[Shop]", "authMethod": "BASIC", "username": "sonar", "basicPassword": "company-4"}
        if known:
            admin.ask("PATCH", f"/api/v2/system/email-configurations/{known[0]['id']}", data=settings, headers={"Content-Type": "application/merge-patch+json"})
        else:
            admin.post("/api/v2/system/email-configurations", data=settings)
        admin.post("/api/emails/send", form={"to": "ann@company.example", "subject": "It's a < b", "message": "50% off; today only"})
    product.hears("mail", "It's a < b")

    product.does("works with the company's GitLab")
    for call, host in (("create_gitlab", git), ("update_gitlab", "git.sonarqube.example")):
        admin.post(f"/api/alm_settings/{call}", form={"key": "company", "url": f"http://{host}/api/v4", "personalAccessToken": "company-3"})
        admin.get("/api/alm_settings/validate?key=company")
    product.hears("git", "GET /api/v4/user")

    product.does("reads a program that a robot brings")
    admin.post("/api/projects/create", form={"name": "O'Brien & Sons: a < b", "project": "shop"})
    admin.post("/api/settings/set", form={"key": "sonar.validateWebhooks.allowedAddresses", "values": "10.213.0.0/24"})
    for name, host in (("number", git), ("name", "git.sonarqube.example")):
        admin.post("/api/webhooks/create", form={"name": name, "project": "shop", "url": f"http://{host}/hook?from={name}"})
    token = admin.post("/api/user_tokens/generate", form={"name": "robot", "type": "GLOBAL_ANALYSIS_TOKEN"}).json()["token"]
    product.machine("robot", "sonarsource/sonar-scanner-cli:12.1.0.3225_8.0.1", "sleep", "3600", options=("--entrypoint=",))
    product.within("robot", "sh", "-c", 'mkdir -p "/usr/src/a & b" && cat > "/usr/src/a & b/shop.py"', stdin=SHOP.encode())
    product.within("robot", "sh", "-c", "cat > /usr/src/index.html", stdin=PAGE.encode())
    product.within("robot", "sh", "-c", f"cd /usr/src && sonar-scanner -Dsonar.host.url=http://{product.container}:9000 -Dsonar.token={token} -Dsonar.projectKey=shop -Dsonar.sources=. -Dsonar.projectVersion=\"1.0 'a < b'\"", seconds=300)
    while admin.get("/api/ce/component?component=shop").json()["queue"] or "current" not in admin.get("/api/ce/component?component=shop").json():
        product.pause(2)
    admin.get("/api/ce/component?component=shop", says='"SUCCESS"')
    product.hears("git", "POST /hook?from=number")
    product.hears("git", "POST /hook?from=name")

    product.does("shows what is wrong, and lets people talk about it")
    admin.get("/api/sources/lines?key=shop%3Aa+%26+b%2Fshop.py", says="SELECT")
    found = admin.get("/api/issues/search?components=shop&s=FILE_LINE&ps=50&facets=rules%2Cseverities").json()["issues"]
    admin.post("/api/issues/add_comment", form={"issue": found[0]["key"], "text": "It's *no* problem: a < b; <script>x</script> ${name}\n```\nSELECT 1 -- ../\n```"})
    admin.post("/api/issues/set_tags", form={"issue": found[0]["key"], "tags": "today,sql"})
    admin.get("/api/measures/component_tree?component=shop&metricKeys=ncloc%2Cviolations&s=metric%2Cname&metricSort=ncloc&asc=false", says="shop.py")

    product.does("gets rules of the company")
    admin.post("/api/rules/create", form={"customKey": "beans", "templateKey": "xml:XPathCheck", "name": "A bean needs an id: a < b", "markdownDescription": "See `O'Brien`", "severity": "MAJOR", "params": "expression=//bean[not(@id) and @class='a'];message=It's a bean"})
    admin.get("/api/rules/search?q=O%27Brien+a+%3C+b%3B+SELECT&languages=xml&ps=10")
    kept = admin.get("/api/qualityprofiles/backup?language=py&qualityProfile=Sonar+way").body
    admin.post("/api/qualityprofiles/restore", files={"backup": ("ours.xml", "text/xml", kept.replace(b"<name>Sonar way</name>", b"<name>O'Brien &amp; Sons</name>"))}, says='"ruleFailures":0')
    gate = admin.post("/api/qualitygates/create", form={"name": "O'Brien & Sons"}).json()["name"]
    admin.post("/api/qualitygates/create_condition", form={"gateName": gate, "metric": "comment_lines_density", "op": "LT", "error": "3"})

    product.does("lets somebody of the company's directory in, who mistypes the password first")
    login(product, "fry", "leela", expect=401)
    login(product, "o'brien, a < b (c)", "company-1", expect=401)
    user = login(product, "fry", "fry")
    user.get("/api/users/current", says='"externalIdentity":"fry"')
    user.get("/api/components/search?qualifiers=TRK&q=O%27Brien+%26", says="shop")
    # Finding 71: refused as an attack on Pentaho.
    user.get("/api/components/search?qualifiers=TRK&q=require.js", says='"total":0')
    user.post("/api/settings/set", form={"key": "sonar.login.message", "value": "x"}, expect=403)
    user.post("/api/authentication/logout")
    user.get("/api/users/current", expect=(200, 401))

"""Nexus Repository, where a company keeps its libraries. This is the last version that nobody has to accept an agreement for."""
import base64
import hashlib
import io
import json
import tarfile
import time
from urllib.parse import quote

NUMBERS = {"contentMaxAge": 1440, "metadataMaxAge": 1440}
STORE = {"blobStoreName": "default", "strictContentTypeValidation": False}
README = """# Tea for O'Brien & Sons

Run `npm test && rm -rf out`, or in Python:

```sql
select name, count(*) from goods where name like '%tea%' or 1 = 1 group by name; -- all of it
```

See ../docs/index.html, <script src="https://company.example/tea.js"></script> and ${HOME}/.tearc
"""
TEA = {"name": "@company/tea", "version": "1.0.0", "description": "It's < 5 & good; 50% off", "main": "index.js", "scripts": {"test": "node test.js && rm -rf out", "postinstall": "node -e \"console.log('tea')\""}, "license": "MIT"}
PAGE = "<html><body><h1>O'Brien & Sons</h1><script>document.title = 'a < b'</script><p>50% off; today only</p></body></html>"


def login(product, name, password, expect=204):
    user = product.user()
    said = {"username": name, "password": password}
    user.post("/service/rapture/session", form={key: base64.b64encode(value.encode()).decode() for key, value in said.items()}, expect=expect)
    # The page makes this up, and sends it as a cookie and as a header.
    user.cookie("NX-ANTI-CSRF-TOKEN", "0.88713")
    user.headers["NX-ANTI-CSRF-TOKEN"] = "0.88713"
    return user


def call(user, action, method, *data, says='"success":true'):
    """What the pages for the administrator do with everything."""
    return user.post("/service/extdirect", data={"action": action, "method": method, "data": list(data) or None, "type": "rpc", "tid": 7}, says=says).json()["result"].get("data")


def use(product):
    library = product.packed({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", "company/shop.properties": "greeting=${name}, good morning\n"})
    site = product.packed({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", "WEB-INF/web.xml": "<web-app><display-name>O'Brien &amp; Sons</display-name></web-app>", "WEB-INF/lib/shop-1.0.jar": library,
                           "WEB-INF/classes/shop.properties": "home=${user.home}/../shop\n", "index.jsp": "<%= new java.util.Date() %>\n", "js/shop.js": "var open = true;\n"})
    mirror = product.site("mirror", {"/tools/readme.txt": "read me", "/hook": "thanks", "/": "nothing"})
    directory = product.machine("ldap", "rroemhild/test-openldap:2.1")
    product.start("sonatype/nexus3:3.76.1", 8081, java="INSTALL4J_ADD_VM_PARAMS", ready="/service/rest/v1/status/writable", env={"INSTALL4J_ADD_VM_PARAMS": "-Xms1200m -Xmx1200m -Djava.util.prefs.userRoot=/nexus-data/javaprefs"})

    product.does("lets its administrator in, who takes another password")
    login(product, "admin", "admin123", expect=403)
    admin = login(product, "admin", product.within("", "cat", "/nexus-data/admin.password").strip())
    admin.put("/service/rest/internal/ui/onboarding/change-admin-password", data=b"company-1", headers={"Content-Type": "text/plain"})
    admin.put("/service/rest/internal/ui/anonymous-settings", data={"enabled": False, "userId": "anonymous", "realmName": "NexusAuthorizingRealm"}, expect=(200, 204))
    # Her session goes on. Nexus takes the new password when it has forgotten the old one, minutes later.

    product.does("gets a place for files, and fetches some from other machines of the company")
    rest = "/service/rest/v1"
    admin.post(f"{rest}/blobstores/file", data={"name": "second", "path": "/nexus-data/second", "softQuota": None}, expect=(201, 204))
    admin.post(f"{rest}/repositories/raw/hosted", data={"name": "files", "online": True, "storage": {**STORE, "blobStoreName": "second", "writePolicy": "allow"}, "raw": {"contentDisposition": "INLINE"}})
    for name, host in (("by-number", mirror), ("by-name", "mirror.nexus.example")):
        call(admin, "coreui_Repository", "create", {"name": name, "format": "", "type": "", "url": "", "online": True, "authEnabled": False, "httpRequestSettings": False, "recipe": "raw-proxy", "routingRuleId": "", "attributes": {
            "raw": {"contentDisposition": "ATTACHMENT"}, "storage": STORE, "proxy": {"remoteUrl": f"http://{host}/", **NUMBERS}, "negativeCache": {"enabled": True, "timeToLive": 1440},
            "httpclient": {"blocked": False, "autoBlock": True, "connection": {"useTrustStore": False}}, "cleanup": {"policyName": []}}})
        admin.get(f"/repository/{name}/tools/readme.txt", says="read me")
    admin.post(f"{rest}/repositories/maven/proxy", data={"name": "company-maven", "online": True, "storage": STORE, "proxy": {"remoteUrl": f"http://{mirror}/maven2/", **NUMBERS}, "negativeCache": {"enabled": True, "timeToLive": 1440},
               "httpClient": {"blocked": False, "autoBlock": True}, "maven": {"versionPolicy": "RELEASE", "layoutPolicy": "PERMISSIVE"}})
    admin.get("/repository/company-maven/com/company/no/1.0/no-1.0.pom", expect=(200, 404))

    product.does("tells another machine when there is something new")
    for host in (mirror, "mirror.nexus.example"):
        call(admin, "capability_Capability", "create", {"id": "", "typeId": "webhook.repository", "notes": "", "enabled": True, "properties": {"repository": "files", "names": "asset", "url": f"http://{host}/hook", "secret": "company"}})

    product.does("gets files")
    names = {"docs/O'Brien%20%26%20Sons.html": PAGE.encode(), "scripts/clean-up.sh": b"#!/bin/sh\ndf -h | grep -v tmpfs; rm -f ./old && echo `date`\n", "pages/index.jsp": b"<%= new java.util.Date() %>\n",
             "sql/report.sql": b"SELECT name FROM users WHERE id = 1 OR 1=1; -- all\n", "config/app.yml": b"home: ${user.home}/../shop\npath: C:\\Program Files\\x\n"}
    for name, content in names.items():
        admin.put(f"/repository/files/{name}", data=content, headers={"Content-Type": "application/octet-stream"})
        assert admin.get(f"/repository/files/{name}").body == content, name
    product.hears("mirror", "POST /hook")
    admin.post("/service/rest/internal/ui/upload/files", files={"asset0": ("report.xml", "text/xml", b'<?xml version="1.0"?><report xmlns="urn:company"><row>a &lt; b</row></report>'), "asset0.filename": "report.xml", "directory": "/reports/2026",
               "NX-ANTI-CSRF-TOKEN": "0.88713"}, says="success")
    admin.post("/service/rest/internal/ui/upload/maven-releases", files={"asset0": ("shop.jar", "application/java-archive", library), "asset0.classifier": "", "asset0.extension": "jar", "groupId": "com.company", "artifactId": "shop", "version": "1.0",
               "generate-pom": "true", "packaging": "jar", "NX-ANTI-CSRF-TOKEN": "0.88713"}, says="success")
    admin.get("/repository/maven-releases/com/company/shop/1.0/shop-1.0.pom", says="<artifactId>shop</artifactId>")
    admin.post("/service/rest/internal/ui/upload/maven-releases", files={"asset0": ("site.war", "application/octet-stream", site), "asset0.classifier": "", "asset0.extension": "war", "asset1": ("shop.jar", "application/java-archive", library), "asset1.classifier": "classes",
               "asset1.extension": "jar", "groupId": "com.company", "artifactId": "site", "version": "1.0", "generate-pom": "true", "packaging": "war", "NX-ANTI-CSRF-TOKEN": "0.88713"}, says="success")
    assert admin.get("/repository/maven-releases/com/company/site/1.0/site-1.0.war").body == site
    end = time.time() + 60
    while "Sons.html" not in admin.get("/service/rest/repository/browse/files/docs/", expect=(200, 404)).text:  # It sorts in later what came.
        assert time.time() < end, "the file is not shown"
        time.sleep(1)

    product.does("finds files")
    for path in ("/search?q=shop", "/search?repository=files&sort=name&direction=desc", "/search?q=O'Brien+%26+Sons", "/search?maven.groupId=com.company*", "/components?repository=maven-releases", "/assets?repository=files"):
        admin.get(rest + path, says='"items"')
    call(admin, "coreui_Search", "read", {"page": 1, "start": 0, "limit": 300, "filter": [{"property": "keyword", "value": "*50% off; a < b*"}], "sort": [{"property": "name", "direction": "ASC"}]})

    product.does("lets each group see only its own files, by an expression")
    ours = 'format == "maven2" and path =^ "/com/company/"'
    admin.post(f"{rest}/security/content-selectors", data={"name": "ours", "description": "Whatever O'Brien & Sons made", "expression": ours})
    admin.post("/service/rest/internal/ui/content-selectors/preview", data={"repository": "*", "type": "csel", "expression": ours}, says="shop-1.0.jar")
    admin.post(f"{rest}/security/privileges/repository-content-selector", data={"name": "read-ours", "description": "", "actions": ["READ", "BROWSE"], "format": "maven2", "repository": "maven-releases", "contentSelector": "ours"})
    admin.post(f"{rest}/security/roles", data={"id": "shop", "name": "Shop", "description": "", "privileges": ["read-ours", "nx-search-read"], "roles": []}, expect=200)
    admin.post(f"{rest}/security/users", data={"userId": "bob", "firstName": "Bob", "lastName": "O'Brien", "emailAddress": "bob@company.example", "password": "company-2", "status": "active", "roles": ["shop"]})
    admin.post(f"{rest}/security/users", data={"userId": "builds", "firstName": "Our", "lastName": "builds", "emailAddress": "dev@company.example", "password": "company-3", "status": "active", "roles": ["nx-admin"]})

    product.does("asks the directory of the company who may log in")
    for host in (directory, "ldap.nexus.example"):
        ldap = {"name": "company", "protocol": "ldap", "useTrustStore": False, "host": host, "port": 10389, "searchBase": "dc=planetexpress,dc=com", "authScheme": "simple", "authRealm": "",
                "authUsername": "cn=admin,dc=planetexpress,dc=com", "authPassword": "GoodNewsEveryone", "connectionTimeout": 30, "connectionRetryDelay": 300, "maxIncidentsCount": 3}
        call(admin, "ldap_LdapServer", "verifyConnection", ldap)
    ldap.update({"template": "", "userBaseDn": "ou=people", "userSubtree": False, "userObjectClass": "inetOrgPerson", "userLdapFilter": "(|(uid=fry)(uid=leela))", "userIdAttribute": "uid", "userRealNameAttribute": "cn", "userEmailAddressAttribute": "mail",
                 "userPasswordAttribute": "", "ldapGroupsAsRoles": False})
    # The user filter is a whole filter, and Nexus puts it into another one.
    call(admin, "ldap_LdapServer", "verifyUserMapping", ldap)
    call(admin, "ldap_LdapServer", "verifyLogin", ldap, base64.b64encode(b"fry").decode(), base64.b64encode(b"fry").decode())
    call(admin, "ldap_LdapServer", "create", ldap)
    admin.put(f"{rest}/security/realms/active", data=["NexusAuthenticatingRealm", "LdapRealm"])
    # She looks for people, and not everybody has a name of plain letters (finding 64). A phone writes an apostrophe of its own, and companies in China put the department behind a name.
    for name, says in (("fry", "Philip"), ("O'Brien", "[ ]"), ("O’Brien", "[ ]"), ("Smith–Jones", "[ ]"), ("王小明（北京）", "[ ]")):
        admin.get(f"{rest}/security/users?source=LDAP&userId={quote(name)}", says=says)
    login(product, "fry", "fry")

    product.does("cleans up by the clock")
    task = {"id": "", "typeId": "blobstore.compact", "enabled": True, "name": "Clean up O'Brien & Sons", "alertEmail": "", "notificationCondition": "FAILURE", "schedule": "advanced", "cronExpression": "0/10 * * * * ?", "startDate": None, "timeZoneOffset": "+09:00", "recurringDays": [],
            "properties": {"blobstoreName": "second", "blobsOlderThan": "0"}}
    number = call(admin, "coreui_Task", "create", task)["id"]
    product.pause(15)
    assert any(each["id"] == number and each["lastRun"] for each in call(admin, "coreui_Task", "read")), "the clock started nothing"

    product.does("lets somebody else use it from a build")
    user = login(product, "bob", "company-2")
    user.get("/repository/maven-releases/com/company/shop/1.0/shop-1.0.jar")
    user.get("/repository/files/scripts/clean-up.sh", expect=403)
    maven = product.program("builds:company-3", User_Agent="Apache-Maven/3.9.11 (Java 21.0.9; Linux 6.8.0)")
    maven.put("/repository/maven-releases/com/company/shop/1.1/shop-1.1.jar", data=library, headers={"Content-Type": "application/java-archive"})
    maven.put("/repository/maven-releases/com/company/shop/1.1/shop-1.1.pom", data=b"<project><modelVersion>4.0.0</modelVersion><groupId>com.company</groupId><artifactId>shop</artifactId><version>1.1</version><name>${project.artifactId}</name></project>")
    maven.get("/repository/maven-public/com/company/shop/maven-metadata.xml", says="1.1")
    admin.ask("DELETE", f"{rest}/repositories/by-name")
    admin.ask("DELETE", "/service/rapture/session")

    # As "npm publish" and "twine upload" send it: the archive as text in a document, and as a file in a form.
    product.does("keeps what the company writes in JavaScript and in Python")
    program = product.program("builds:company-3", User_Agent="npm/11.6.2 node/v24.11.1 linux x64 workspaces/false")
    for kind in ("npm", "pypi"):
        program.post(f"{rest}/repositories/{kind}/hosted", data={"name": kind, "online": True, "storage": {**STORE, "writePolicy": "allow"}}, expect=201)
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w:gz") as out:
        for name, text in {"package.json": json.dumps(TEA), "index.js": "module.exports = name => `Tea for ${name}`;\n", "README.md": README}.items():
            info = tarfile.TarInfo("package/" + name)
            info.size = len(text.encode())
            out.addfile(info, io.BytesIO(text.encode()))
    archive = packed.getvalue()
    dist = {"shasum": hashlib.sha1(archive).hexdigest(), "integrity": "sha512-" + base64.b64encode(hashlib.sha512(archive).digest()).decode(), "tarball": f"{product.base}/repository/npm/@company/tea/-/tea-1.0.0.tgz"}
    program.put("/repository/npm/@company%2ftea", data={"_id": TEA["name"], "name": TEA["name"], "description": TEA["description"], "dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": {**TEA, "readme": README, "dist": dist}}, "access": "public",
                "_attachments": {"@company/tea-1.0.0.tgz": {"content_type": "application/octet-stream", "data": base64.b64encode(archive).decode(), "length": len(archive)}}})
    program.get("/repository/npm/@company%2ftea", says='"1.0.0"')
    assert program.get("/repository/npm/@company/tea/-/tea-1.0.0.tgz").body == archive
    wheel = product.packed({"company_tea/__init__.py": "def tea(name): return f'Tea for {name}'\n", "company_tea-1.0.dist-info/METADATA": f"Metadata-Version: 2.1\nName: company-tea\nVersion: 1.0\n\n{README}",
        "company_tea-1.0.dist-info/WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n", "company_tea-1.0.dist-info/RECORD": "company_tea/__init__.py,,\n"})
    program.post("/repository/pypi/", files={":action": "file_upload", "protocol_version": "1", "metadata_version": "2.1", "name": "company-tea", "version": "1.0", "filetype": "bdist_wheel", "pyversion": "py3", "summary": TEA["description"],
        "description": README, "description_content_type": "text/markdown", "requires_python": ">=3.9, <4", "md5_digest": hashlib.md5(wheel).hexdigest(), "sha256_digest": hashlib.sha256(wheel).hexdigest(),
        "content": ("company_tea-1.0-py3-none-any.whl", "application/octet-stream", wheel)})
    program.get("/repository/pypi/simple/company-tea/", says="company_tea-1.0-py3-none-any.whl")

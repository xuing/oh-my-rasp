"""Dependency-Track: what a shop's programs are made of, and what is wrong with it."""
import base64
import json
import time
import urllib.parse

SHOP = "O'Brien & Sons"
WORD = "cl30's; p&ss"
# What its page sends as the number of something that has none yet.
NEW = "00000000-0000-0000-0000-000000000000"

PARTS = {
    "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
    "metadata": {"timestamp": "2026-12-20T10:00:00Z", "component": {"type": "application", "bom-ref": "shop", "name": "Shop", "version": "1.0"}},
    "components": [
        {"type": "library", "bom-ref": "tea", "group": "com.example.tea", "name": "tea-core", "version": "1.2.0", "description": f"It's {SHOP}; 50% off, a < b. Select it from ../list for ${{name}}",
         "purl": "pkg:maven/com.example.tea/tea-core@1.2.0?type=jar", "licenses": [{"license": {"id": "Apache-2.0"}}]},
        {"type": "library", "bom-ref": "cups", "group": "com.example.tea", "name": "cups", "version": "3.0", "purl": "pkg:maven/com.example.tea/cups@3.0?type=jar", "licenses": [{"license": {"name": "O'Brien's own <b>licence</b>"}}]}],
    "dependencies": [{"ref": "shop", "dependsOn": ["tea"]}, {"ref": "tea", "dependsOn": ["cups"]}]}

PARTS_AS_XML = """<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1" serialNumber="urn:uuid:5f0c1a2e-6f56-4f0e-9d8f-0b8f3a1c2d3e">
  <metadata><component type="application" bom-ref="till"><name>Till of O'Brien &amp; Sons</name><version>2</version></component></metadata>
  <components>
    <component type="library" bom-ref="coins"><group>org.example</group><name>coins</name><version>0.9</version><description>It's for a &lt; b; $5 off</description><purl>pkg:maven/org.example/coins@0.9</purl></component>
  </components>
</bom>
"""

# How the public list of flaws, or a copy of it inside, says when it was last changed.
STAMP = "lastModifiedDate:2026-12-26T03:00:01-05:00\r\nsize:2\r\nzipSize:2\r\ngzSize:2\r\nsha256:" + 64 * "0" + "\r\n"

LETTER = """{
  "text": "{{ notification.title | escape(strategy='json') }}: {{ notification.content | escape(strategy='json') }}",
  {% if notification.level == "INFORMATIONAL" %}"why": "it's only to know",{% endif %}
  "when": "{{ timestamp }}"
}"""


def use(product):
    product.machine("database", "postgres:18-alpine", env={"POSTGRES_DB": "dtrack", "POSTGRES_USER": "shop", "POSTGRES_PASSWORD": "sh0p"})
    product.within("database", "psql", "-h", "127.0.0.1", "-U", "shop", "-d", "dtrack", "-c", "select 1")
    mail = product.mail("mail")
    hook = product.site("hook")
    known = "<metadata><groupId>com.example.tea</groupId><artifactId>{0}</artifactId><versioning><latest>9.1</latest><release>9.1</release><versions><version>1.2.0</version><version>9.1</version></versions><lastUpdated>20261220100000</lastUpdated></versioning></metadata>"
    store = product.site("store", {f"/maven/com/example/tea/{name}/maven-metadata.xml": known.format(name) for name in ("tea-core", "cups")} | {"/feeds/": STAMP})
    product.start("dependencytrack/apiserver:5.2.3", 8080, ready="/api/version", env={
        "DT_DATASOURCE_URL": "jdbc:postgresql://database.dependencytrack.example:5432/dtrack", "DT_DATASOURCE_USERNAME": "shop", "DT_DATASOURCE_PASSWORD": "sh0p",
        "DT_OUTBOUND_ALLOWED_DESTINATIONS": "external,private", "DT_TELEMETRY_SUBMISSION_DEFAULT_ENABLED": "false"})

    def lets_in(name, word):
        user = product.user()
        user.headers["Authorization"] = "Bearer " + user.post("/api/v1/user/login", form={"username": name, "password": word}).text
        return user

    def done(user, token):
        end = time.time() + 90
        while user.get(f"/api/v1/event/token/{token}").json()["processing"]:
            assert time.time() < end, "it is still at work"
            product.pause(1)

    product.does("lets people in")
    product.user().post("/api/v1/user/login", form={"username": "admin", "password": "it's wrong"}, expect=401)
    product.user().post("/api/v1/user/forceChangePassword", form={"username": "admin", "password": "admin", "newPassword": "Sh0p; it's new", "confirmPassword": "Sh0p; it's new"})
    ann = lets_in("admin", "Sh0p; it's new")
    ann.put("/api/v2/extension-points/vuln-data-source/extensions/nvd/config", data={"config": {"enabled": False, "cveFeedsUrl": "https://nvd.nist.gov/feeds"}})
    team = ann.put("/api/v1/team", data={"name": SHOP}).json()["uuid"]
    for right in ("BOM_UPLOAD", "VIEW_PORTFOLIO", "PROJECT_CREATION_UPLOAD", "VIEW_VULNERABILITY", "VIEW_POLICY_VIOLATION"):
        ann.post(f"/api/v1/permission/{right}/team/{team}")
    ann.put("/api/v1/user/managed", data={"username": "cleo", "fullname": "Cleo O'Brien", "email": "cleo@company.example", "newPassword": WORD, "confirmPassword": WORD, "forcePasswordChange": False, "nonExpiryPassword": True, "suspended": False})
    ann.post("/api/v1/user/cleo/membership", data={"uuid": team})
    cleo = lets_in("cleo", WORD)
    cleo.get("/api/v1/user/self", says=SHOP)
    cleo.put("/api/v1/policy", data={"uuid": NEW, "name": "mine", "operator": "ANY", "violationState": "INFO"}, expect=403)
    builds = product.program()
    builds.headers["X-Api-Key"] = ann.put(f"/api/v1/team/{team}/key").json()["key"]

    product.does("takes what a program is made of")
    # Names of the shop's own are not asked for outside, but in its own store.
    ann.post("/api/v1/configProperty/aggregate", data=[{"groupName": "internal-components", "propertyName": "groups.regex", "propertyValue": "(com|org)\\.example(\\..*)?"}, {"groupName": "general", "propertyName": "base.url", "propertyValue": "http://track.company.example"}])
    ann.post("/api/v2/secrets", data={"name": "STORE", "value": "it's a s3cret; a < b", "description": f"for the store of {SHOP}"})
    for where in ("store.dependencytrack.example", store):
        ann.put("/api/v1/repository", data={"type": "MAVEN", "identifier": f"by {where}", "url": f"http://{where}/maven", "internal": True, "authenticationRequired": True, "username": "shop", "password": "STORE", "enabled": True})
    sent = builds.post("/api/v1/bom", files={"autoCreate": "true", "projectName": f"Shop of {SHOP}", "projectVersion": "1.0; it's new", "projectTags": "tea,50% off", "bom": ("parts (1).json", "application/json", json.dumps(PARTS).encode())}).json()
    done(builds, sent["token"])
    shop = sent["projectUuid"]
    product.hears("store", "GET /maven/com/example/tea/tea-core/maven-metadata.xml")
    end = time.time() + 60
    while not ann.get("/api/v1/repository/latest?" + urllib.parse.urlencode({"purl": "pkg:maven/com.example.tea/tea-core@1.2.0"}), expect=(200, 204, 404)).text.count("9.1"):
        assert time.time() < end, "it does not know the newest one"
        product.pause(1)
    sent = cleo.put("/api/v1/bom", data={"projectName": "Till <b>new</b>", "projectVersion": "a < b", "autoCreate": True, "bom": base64.b64encode(PARTS_AS_XML.encode()).decode()}).json()
    done(cleo, sent["token"])
    found = cleo.get("/api/v1/project?" + urllib.parse.urlencode({"searchText": "O'Brien", "sortName": "name", "sortOrder": "desc", "pageSize": 5, "pageNumber": 1})).json()
    assert [each["uuid"] for each in found] == [shop], found
    cleo.get("/api/v1/project/tag/" + urllib.parse.quote("50% off"), says=shop)
    parts = {each["name"]: each["uuid"] for each in cleo.get(f"/api/v1/component/project/{shop}?" + urllib.parse.urlencode({"sortName": "name", "sortOrder": "asc"})).json()}
    assert sorted(parts) == ["cups", "tea-core"], parts
    cleo.get(f"/api/v1/component/{parts['tea-core']}", says="50% off, a < b. Select it from ../list for ${name}")
    cleo.get(f"/api/v1/dependencyGraph/project/{shop}/directDependencies", says="tea-core")
    cleo.get(f"/api/v1/bom/cyclonedx/project/{shop}?format=xml&variant=inventory&download=true", says="O'Brien")
    cleo.get("/api/v1/search?" + urllib.parse.urlencode({"query": "O'Brien & Sons: a < b"}), expect=(200, 404))
    ann.ask("PATCH", f"/api/v1/project/{shop}", data={"description": "Select it from our list; it's <b>new</b>. C:\\Program Files\\x or ../shop, ${name}", "externalReferences": [{"type": "website", "url": "http://www.example.org/?a=1&b=2"}]})
    ann.put(f"/api/v1/project/{shop}/property", data={"groupName": "of the shop", "propertyName": "who's in charge", "propertyValue": f"{SHOP}; a < b", "propertyType": "STRING", "description": "50% off"})
    copy = ann.put("/api/v1/project/clone", data={"project": shop, "version": "2.0", "includeTags": True, "includeComponents": True, "includeServices": True, "includeProperties": True, "includeAuditHistory": True, "includeACL": True}).json()
    done(ann, copy["token"])

    product.does("judges it by rules of one's own")
    rule = ann.put("/api/v1/policy", data={"uuid": NEW, "name": "It's ours; a < b", "operator": "ANY", "violationState": "WARN"}).json()["uuid"]
    for condition in ({"subject": "EXPRESSION", "value": "component.name.startsWith('tea') && project.name.contains(\"O'Brien\")", "violationType": "OPERATIONAL"},
                      {"subject": "EXPRESSION", "value": "project.tags.exists(tag, tag.endsWith('off')) && size(component.version) > 2 ? component.name.matches('c[a-z]+s') : false", "violationType": "OPERATIONAL"},
                      {"subject": "COORDINATES", "value": json.dumps({"group": "com.example.*", "name": "cups", "version": ">=2.0"})}):
        ann.put(f"/api/v1/policy/{rule}/condition", data={"operator": "MATCHES", **condition})
    ann.put(f"/api/v1/policy/{rule}/condition", data={"subject": "EXPRESSION", "operator": "MATCHES", "value": "component.nome == 'x'", "violationType": "OPERATIONAL"}, expect=400, says="undefined field")
    done(ann, ann.post(f"/api/v1/finding/project/{shop}/analyze").json()["token"])
    told = cleo.get(f"/api/v1/violation/project/{shop}").json()
    assert {each["component"]["name"] for each in told} == {"cups", "tea-core"}, told
    ann.put("/api/v1/violation/analysis", data={"component": told[0]["component"]["uuid"], "policyViolation": told[0]["uuid"], "analysisState": "APPROVED", "comment": "It's fine; 50% off, a < b", "isSuppressed": False})
    flaw = {"vulnId": "SHOP-2026-1", "source": "INTERNAL", "title": "It's a leak in the pot", "description": "Tea runs out; `a < b`. <script>alert('tea')</script> is only text, as is ../../pot or select * from pots", "severity": "HIGH", "recommendation": "Mend it; don't drink",
            "cvssV3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L", "affectedComponents": [{"identityType": "PURL", "identity": "pkg:maven/com.example.tea/tea-core@1.2.0", "versionType": "EXACT", "version": "1.2.0"}]}
    ann.put("/api/v1/vulnerability", data=flaw)
    ann.post("/api/v1/vulnerability/source/INTERNAL/vuln/SHOP-2026-1/component/" + parts["tea-core"])
    number = ann.get("/api/v1/vulnerability/source/INTERNAL/vuln/SHOP-2026-1").json()["uuid"]
    ann.put("/api/v1/analysis", data={"project": shop, "component": parts["tea-core"], "vulnerability": number, "analysisState": "NOT_AFFECTED", "analysisJustification": "CODE_NOT_REACHABLE", "analysisResponse": "WILL_NOT_FIX", "analysisDetails": "it's never hot", "comment": f"asked {SHOP}", "isSuppressed": False})
    cleo.get(f"/api/v1/finding/project/{shop}", says="It's a leak in the pot")
    ann.get(f"/api/v1/vex/cyclonedx/project/{shop}?download=true", says="not_affected")

    product.does("tells others about it")
    makers = {each["name"]: each for each in ann.get("/api/v1/notification/publisher").json()}
    own = ann.put("/api/v1/notification/publisher", data={"name": f"Letters of {SHOP}", "description": "it's new", "extensionName": "webhook", "template": LETTER, "templateMimeType": "application/json"}).json()
    ann.put("/api/v2/extension-points/notification-publisher/extensions/email/config", data={"config": {"enabled": True, "host": "mail.dependencytrack.example", "port": 25, "senderAddress": "shop@company.example", "sslEnabled": False, "startTlsEnabled": False}})
    rules = {}
    for name, maker, asked in (("by name", own, {"destinationUrl": "http://hook.dependencytrack.example/named"}), ("by number; it's new", makers["Webhook"], {"destinationUrl": f"http://{hook}/numbered"}),
                               ("by letter", makers["Email"], {"recipientAddresses": ["ann@company.example"], "subjectPrefix": f"[{SHOP}]"})):
        rule = ann.put("/api/v1/notification/rule", data={"name": name, "scope": "PORTFOLIO", "level": "INFORMATIONAL", "publisher": {"uuid": maker["uuid"]}}).json()
        ann.post("/api/v1/notification/rule", data={**rule, "enabled": True, "notifyChildren": True, "notifyOn": ["BOM_CONSUMED", "BOM_PROCESSED", "NEW_VULNERABILITY", "PROJECT_CREATED", "POLICY_VIOLATION"], "publisherConfig": json.dumps(asked),
                                                  "filterExpression": "!has(subject.project) || subject.project.name.contains(\"O'Brien\")"})
        rules[name] = rule["uuid"]
        ann.post(f"/api/v1/notification/publisher/test/{rule['uuid']}")
    newer = {"projectName": f"Shop of {SHOP}", "projectVersion": "3.0", "autoCreate": True, "bom": base64.b64encode(json.dumps(PARTS | {"version": 2}).encode()).decode()}
    done(builds, builds.put("/api/v1/bom", data=newer).json()["token"])
    product.hears("hook", "POST /named")
    product.hears("hook", "POST /numbered")
    product.hears("mail", "Violated Policy:   It's ours; a < b")

    product.does("asks a list of flaws inside")
    for where in ("store.dependencytrack.example", store):
        answer = ann.post("/api/v2/extension-points/vuln-data-source/extensions/nvd/test", data={"config": {"enabled": True, "cveFeedsUrl": f"http://{where}/feeds"}}).json()
        assert {each["status"] for each in answer["checks"]} == {"PASSED"}, answer

    product.does("decides by itself what is no flaw")
    ann.post("/api/v2/vuln-policies", data={"name": "It's no leak here; a < b", "description": f"asked {SHOP}", "author": "Ann", "operation_mode": "APPLY", "priority": 5, "analysis": {"state": "FALSE_POSITIVE", "details": "it's only steam", "suppress": False},
                                            "condition": "component.name.startsWith('tea') && vuln.id == \"SHOP-2026-1\" && project.version == '3.0'"})
    newest = next(each["uuid"] for each in ann.get("/api/v1/project?" + urllib.parse.urlencode({"name": f"Shop of {SHOP}"})).json() if each["version"] == "3.0")
    done(ann, ann.post(f"/api/v1/finding/project/{newest}/analyze").json()["token"])
    found = cleo.get(f"/api/v1/finding/project/{newest}").json()
    assert [each["analysis"]["state"] for each in found] == ["FALSE_POSITIVE"], found
    cleo.get("/api/v1/metrics/portfolio/current")
    cleo.post("/api/v1/user/logout")
    cleo.get("/api/v1/user/self", expect=401)

"""ThingsBoard: kettles say how hot they are, rules in two languages decide what that means and tell a machine inside, and people look at it."""
import json
import re
import socket
import struct
import time
import urllib.parse

# The last line of releases that starts without a licence.
IMAGE = "thingsboard/tb-node:4.3.1.9"
SHOP = "O'Brien & Sons"
WORDS = "It's a < b, 50% off; today only: ../x, C:\\Program Files\\x, ${name}. Select what you want from it."

HOT = "return msg.temperature > 80 && metadata.deviceName != \"O'Brien\";  // it's too hot"
CHANGE = """// Celsius to Fahrenheit, as the shop in Boston wants it
var made = {temperature: msg.temperature, fahrenheit: Math.round(msg.temperature * 9 / 5 + 32), note: "it's " + metadata.deviceName};
if (msg.name != null) { made.name = msg.name; }
metadata.year = String(new Date().getFullYear());
return {msg: made, metadata: metadata, msgType: msgType};"""
CHANGE_TBEL = CHANGE.replace("String(new Date().getFullYear())", "'' + new Date().getFullYear()")
WHERE = """function where(name) {
  return name.indexOf('Kettle') == 0 ? ['kitchen'] : ['cellar'];
}
return where(metadata.deviceName);"""
DETAILS = """var details = {};
details.says = "It's " + msg.temperature + " degrees; a < b";
return details;"""
TELLS = "return '\\nIncoming message:\\n' + JSON.stringify(msg) + '\\nIncoming metadata:\\n' + JSON.stringify(metadata);"
WIDGET = {
    "templateHtml": '<div class="kettle" (click)="more($event)">\n  <b id="says">It\'s ${temperature}</b> &amp; a &lt; b\n  <script type="text/x-note">50% off; today only</script>\n</div>',
    "templateCss": ".kettle { background: url('data:image/gif;base64,R0lGODlhAQABAAAAACw='); }\n.kettle > b { color: #c33; }",
    "controllerScript": """self.onInit = function() {
  // It's called once
  self.ctx.$scope.more = function(event) { self.ctx.http.get('/api/auth/user').subscribe(function(me) { alert("It's " + me.name); }); };
};
self.onDataUpdated = function() {
  var data = self.ctx.data[0].data;
  if (data.length > 0) { $('#says', self.ctx.$container).text("It's " + data[data.length - 1][1]); }
};""",
    "settingsForm": [], "dataKeySettingsForm": [], "type": "latest", "sizeX": 6, "sizeY": 4, "resources": [{"url": "https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"}],
    "defaultConfig": json.dumps({"datasources": [], "title": SHOP, "settings": {}})}
GIF = bytes.fromhex("47494638396101000100800000ffffff00000021f90401000000002c00000000010001000002024401003b")


def use(product):
    shop = product.site("shop", {"/hook": '{"state": "heard; a < b"}', "/api/chat": """{"model": "tea", "created_at": "2026-12-26T00:00:00Z", "message": {"role": "assistant", "content": "It's warm"}, "done": true, "done_reason": "stop"}"""})
    letters = product.mail("mail")
    product.machine("database", "postgres:18-alpine", env={"POSTGRES_DB": "thingsboard", "POSTGRES_PASSWORD": "postgres"})
    product.within("database", "psql", "-h", "127.0.0.1", "-U", "postgres", "-d", "thingsboard", "-c", "select 1")
    # With a table for each month, this version sometimes writes the first value before it has made one, and then cannot make it any more.
    settings = {"SPRING_DATASOURCE_URL": "jdbc:postgresql://database.thingsboard.example:5432/thingsboard", "SQL_POSTGRES_TS_KV_PARTITIONING": "INDEFINITE", "JAVA_OPTS": "-Xms1g -Xmx2g"}
    product.machine("first", IMAGE, env={**settings, "INSTALL_TB": "true"})
    product.hears("first", "Installation finished successfully!", 240)
    product.start(IMAGE, 8080, java="JAVA_OPTS", ready="/login", env=settings)
    host = urllib.parse.urlsplit(product.base).hostname

    def comes(name, password):
        token = product.user().post("/api/auth/login", data={"username": name, "password": password}).json()["token"]
        return product.user(**{"X-Authorization": f"Bearer {token}"})

    product.does("lets its administrator in, who mistypes the password first, sets up mail and lets a shop in")
    product.user().post("/api/auth/login", data={"username": "sysadmin@thingsboard.org", "password": "wrong"}, expect=401)
    root = comes("sysadmin@thingsboard.org", "sysadmin")
    root.get("/api/auth/user", says="SYS_ADMIN")
    mail = root.get("/api/admin/settings/mail").json()
    for host_of_mail in ("mail.thingsboard.example", letters):
        mail["jsonValue"].update({"mailFrom": "Tea & Co <tea@shop.example>", "smtpHost": host_of_mail, "smtpPort": "25", "username": "", "password": ""})
        root.post("/api/admin/settings/testMail", data=mail)
    root.post("/api/admin/settings", data=mail)
    product.hears("mail", "Subject: Test message from Thingsboard")
    tenant = root.post("/api/tenant", data={"title": SHOP, "region": "Global", "additionalInfo": {"description": WORDS}}).json()

    def joins(boss, email, authority, **more):
        """Somebody gets a login, and chooses a password at the address that he was sent."""
        user = boss.post("/api/user?sendActivationMail=false", data={"email": email, "authority": authority, "firstName": "Ann", "lastName": "O'Brien", "additionalInfo": {"description": WORDS}, **more}).json()
        link = boss.get(f"/api/user/{user['id']['id']}/activationLink").text
        word = re.search(r"activateToken=([\w-]+)", link)[1]
        product.user().get(f"/api/noauth/activate?activateToken={word}", expect=303)
        product.user().post("/api/noauth/activate?sendActivationMail=true", data={"activateToken": word, "password": "Green-cups-2026"})
        return user

    joins(root, "ann@shop.example", "TENANT_ADMIN", tenantId=tenant["id"])
    product.hears("mail", "To: ann@shop.example")
    ann = comes("ann@shop.example", "Green-cups-2026")

    product.does("tries scripts in both languages in the editor of the rules")
    asked = {"argNames": ["msg", "metadata", "msgType"], "msg": json.dumps({"temperature": 91, "name": SHOP}), "metadata": {"deviceName": "Kettle 1"}, "msgType": "POST_TELEMETRY_REQUEST"}
    for language, change in {"TBEL": CHANGE_TBEL, "JS": CHANGE}.items():
        for kind, script, says in (("filter", HOT, '"true"'), ("switch", WHERE, "kitchen"), ("update", change, "it's Kettle 1"), ("string", TELLS, "Incoming message"), ("json", DETAILS, "It's 91 degrees; a < b")):
            # Findings 121 and 122: once the agent refused these. A thread that nobody can ask for ann compiles TBEL, and the sandbox for JavaScript writes the script anew.
            answer = ann.post(f"/api/ruleChain/testScript?scriptLang={language}", data={"script": script, "scriptType": kind, **asked}).json()
            assert not answer.get("error") and says in json.dumps(answer), (language, kind, answer)
    ann.post("/api/ruleChain/testScript?scriptLang=JS", data={"script": "return msg.temperature >", "scriptType": "filter", **asked}, says="error")

    product.does("lets kettles in, which say by two protocols how hot they are")
    kettles = {}
    for name in ("Kettle 1", "Pot 2"):
        kettle = ann.post(f"/api/device?accessToken={name.replace(' ', '')}Green2026", data={"name": name, "type": "tea; hot", "label": SHOP, "additionalInfo": {"description": WORDS}}).json()
        kettles[name] = kettle["id"]
    ann.get(f"/api/device/{kettles['Kettle 1']['id']}/credentials", says="Kettle1Green2026")
    kettle = product.program()
    kettle.post("/api/v1/Kettle1Green2026/telemetry", data={"temperature": 21, "note": WORDS + " <b>bold</b>"})
    kettle.post("/api/v1/Kettle1Green2026/attributes", data={"serial": "A-1", "owner": SHOP, "path": "C:\\Program Files\\x"})
    ann.post(f"/api/plugins/telemetry/DEVICE/{kettles['Kettle 1']['id']}/attributes/SHARED_SCOPE", data={"limit": 80, "greeting": "It's tea; a < b"})
    kettle.get("/api/v1/Kettle1Green2026/attributes?clientKeys=owner&sharedKeys=limit,greeting", says="It's tea; a < b")
    kettle.post("/api/v1/nobody/telemetry", data={"temperature": 1}, expect=401)

    def says_by_mqtt(token, **values):
        """What a kettle sends by the other protocol: that it is there, and one message."""
        with socket.create_connection((host, 1883), timeout=30) as wire:
            hello = b"\x00\x04MQTT\x04\x82\x00\x3c" + struct.pack(">H", 3) + b"pot" + struct.pack(">H", len(token)) + token.encode()
            wire.sendall(bytes([0x10, len(hello)]) + hello)
            assert wire.recv(4)[3] == 0, "the kettle was not let in"
            topic = b"v1/devices/me/telemetry"
            message = struct.pack(">H", len(topic)) + topic + b"\x00\x01" + json.dumps(values).encode()
            wire.sendall(bytes([0x32, 0x80 | len(message) % 128, len(message) // 128]) + message)
            assert wire.recv(4)[0] == 0x40, "the kettle was not heard"

    says_by_mqtt("Pot2Green2026", temperature=55, note=f"It's by MQTT, from {SHOP}; a < b, and this makes the message longer than one byte of its length can say, 50% off")

    def value(name, key, says):
        """Waits until a kettle has this value."""
        end = time.time() + 60
        while str(says) not in (now := ann.get(f"/api/plugins/telemetry/DEVICE/{kettles[name]['id']}/values/timeseries?keys={key}").text):
            assert time.time() < end, (name, key, now)
            time.sleep(1)

    value("Pot 2", "note", "It's by MQTT")
    value("Kettle 1", "note", "50% off; today only")

    product.does("lets rules change what a kettle says, ask a machine inside, write a letter and raise an alarm")

    def node(kind, name, **configuration):
        return {"type": f"org.thingsboard.rule.engine.{kind}", "name": name, "configurationVersion": {"rest.TbRestApiCallNode": 3, "telemetry.TbMsgTimeseriesNode": 1}.get(kind, 0),
                "configuration": configuration, "additionalInfo": {"description": WORDS, "layoutX": 300, "layoutY": 150}, "debugSettings": {"failuresEnabled": True, "allEnabled": True}}

    def script(kind, name, language, text, tbel="", **more):
        return node(kind, name, scriptLang=language, jsScript=text, tbelScript=tbel or text, **more)

    def asks(name, address, method="POST"):
        return node("rest.TbRestApiCallNode", name, restEndpointUrlPattern=address, requestMethod=method, headers={"Content-Type": "application/json", "X-Shop": SHOP}, useSimpleClientHttpFactory=False, readTimeoutMs=0,
                    maxParallelRequestsCount=0, parseToPlainText=False, enableProxy=False, useSystemProxyProperties=False, proxyPort=0, credentials={"type": "anonymous"}, ignoreRequestBody=False, maxInMemoryBufferSizeInKb=256)

    nodes = [
        script("transform.TbTransformMsgNode", "Fahrenheit", "TBEL", CHANGE, CHANGE_TBEL),
        script("transform.TbTransformMsgNode", "Fahrenheit once more", "JS", CHANGE, CHANGE_TBEL),
        node("telemetry.TbMsgTimeseriesNode", "Keep it", defaultTTL=0, useServerTs=False, processingSettings={"type": "ON_EVERY_MESSAGE"}),
        script("filter.TbJsFilterNode", "Too hot?", "TBEL", HOT),
        script("filter.TbJsFilterNode", "Too hot? (JS)", "JS", HOT),
        script("filter.TbJsSwitchNode", "Where is it?", "JS", WHERE),
        node("action.TbCreateAlarmNode", "Alarm", alarmType="Too hot; it's urgent", scriptLang="TBEL", alarmDetailsBuildJs=DETAILS, alarmDetailsBuildTbel=DETAILS, severity="CRITICAL", propagate=False, propagateToOwner=False,
             propagateToTenant=False, useMessageAlarmData=False, overwriteAlarmDetails=False, dynamicSeverity=False, relationTypes=[]),
        asks("Tell the shop by name", "http://shop.thingsboard.example/hook?kettle=${deviceName}&temperature=$[temperature]"),
        asks("Tell the shop by number", f"http://{shop}/hook?by=number&year=${{year}}"),
        node("mail.TbMsgToEmailNode", "Letter", fromTemplate="tea@shop.example", toTemplate="bob@shop.example", subjectTemplate="${deviceName} is hot; it's $[temperature]", bodyTemplate="<b>${deviceName}</b> has $[temperature] degrees: a &lt; b", mailBodyType="true"),
        node("mail.TbSendEmailNode", "Send it", useSystemSmtpSettings=True, smtpHost="localhost", smtpPort=25, smtpProtocol="smtp", timeout=10000, enableTls=False, tlsVersion="TLSv1.2", enableProxy=False),
        script("action.TbLogNode", "Log", "JS", TELLS),
    ]
    lines = [(0, 1, "Success"), (1, 2, "Success"), (2, 3, "Success"), (3, 4, "True"), (4, 5, "True"), (5, 6, "kitchen"), (5, 7, "kitchen"), (5, 8, "kitchen"), (5, 9, "kitchen"), (9, 10, "Success"), (7, 11, "Success")]
    chain = ann.post("/api/ruleChain", data={"name": f"Kettles of {SHOP}; a < b", "type": "CORE", "debugMode": False, "additionalInfo": {"description": WORDS}}).json()
    plan = {"ruleChainId": chain["id"], "firstNodeIndex": 0, "nodes": nodes, "connections": [{"fromIndex": here, "toIndex": there, "type": how} for here, there, how in lines]}
    ann.post("/api/ruleChain/metadata", data=plan)
    profile = ann.get(f"/api/deviceProfileInfos?pageSize=10&page=0&textSearch={urllib.parse.quote('tea; hot')}").json()["data"][0]
    profile = ann.get(f"/api/deviceProfile/{profile['id']['id']}").json()
    ann.post("/api/deviceProfile", data={**profile, "defaultRuleChainId": chain["id"], "description": WORDS})
    product.pause(2)
    kettle.post("/api/v1/Kettle1Green2026/telemetry", data={"temperature": 93, "name": SHOP})
    value("Kettle 1", "fahrenheit", 199)
    product.hears("shop", "POST /hook?kettle=Kettle%201&temperature=93")
    product.hears("shop", "POST /hook?by=number&year=20")
    product.hears("mail", "Subject: Kettle 1 is hot; it's 93")
    says_by_mqtt("Pot2Green2026", temperature=99, note="It's too hot in the cellar as well; a < b, and here are some more words, so that the message has two bytes for its length: 50% off, today only")
    value("Pot 2", "fahrenheit", 210)

    product.does("works out new values with formulas, and tries them first")
    source = {"t": {"refEntityKey": {"key": "temperature", "type": "TS_LATEST"}, "defaultValue": "0"}}
    formula = "// it's Kelvin\nvar kelvin = t + 273;\nreturn {\"kelvin\": kelvin, \"says\": \"It's \" + kelvin + \" K; a < b\"};"
    tried = ann.post("/api/calculatedField/testScript", data={"expression": formula, "arguments": {"t": {"type": "SINGLE_VALUE", "ts": int(time.time() * 1000), "value": 20}}}).json()
    assert "It's 293 K; a < b" in json.dumps(tried) and not tried.get("error"), tried
    kept = {"type": "TIME_SERIES", "strategy": {"type": "IMMEDIATE", "saveTimeSeries": True, "saveLatest": True, "sendWsUpdate": True, "processCfs": True}}
    for name, kind, expression, output in (("Kelvin; it's new", "SCRIPT", formula, kept), ("Half", "SIMPLE", "(t + 1) / 2", {**kept, "name": "half", "decimalsByDefault": 1})):
        ann.post("/api/calculatedField", data={"name": name, "type": kind, "entityId": kettles["Kettle 1"], "debugSettings": {"allEnabled": True}, "configuration": {"type": kind, "arguments": source, "expression": expression, "output": output}})
    product.pause(2)
    kettle.post("/api/v1/Kettle1Green2026/telemetry", data={"temperature": 31})
    value("Kettle 1", "says", "It's 304 K; a < b")
    value("Kettle 1", "half", 16)

    product.does("looks after the alarms and tells people through a machine inside")
    alarm = ann.get("/api/alarms?pageSize=10&page=0&sortProperty=createdTime&sortOrder=DESC&textSearch=" + urllib.parse.quote("it's urgent"), says="It's 93 degrees; a < b").json()["data"][0]["id"]["id"]
    ann.post(f"/api/alarm/{alarm}/comment", data={"type": "OTHER", "comment": {"text": WORDS}})
    ann.post(f"/api/alarm/{alarm}/ack")
    ann.post(f"/api/alarm/{alarm}/clear")
    ann.get(f"/api/alarm/{alarm}/comment?pageSize=10&page=0", says="50% off; today only")
    text = {"enabled": True, "body": "It's ${recipientEmail} & a < b", "subject": "Tea; it's ready"}
    template = ann.post("/api/notification/template", data={"name": "Tea; it's ready", "notificationType": "GENERAL", "configuration": {"deliveryMethodsTemplates": {
        "WEB": {**text, "method": "WEB"}, "EMAIL": {**text, "method": "EMAIL", "body": "<p>It's ${recipientFirstName} &amp; a &lt; b</p>"}, "MICROSOFT_TEAMS": {**text, "method": "MICROSOFT_TEAMS", "body": "It's ready; a < b"}}}}).json()
    targets = [ann.post("/api/notification/target", data={"name": "All of us", "configuration": {"type": "PLATFORM_USERS", "usersFilter": {"type": "TENANT_ADMINISTRATORS"}}}).json()["id"]["id"]]
    for place in ("shop.thingsboard.example", shop):
        targets.append(ann.post("/api/notification/target", data={"name": f"Kitchen {place}", "configuration": {"type": "MICROSOFT_TEAMS", "webhookUrl": f"http://{place}/hook?from=teams", "channelName": "Kitchen", "useOldApi": True}}).json()["id"]["id"])
    request = {"targets": targets, "templateId": template["id"], "additionalConfig": {"enabledDeliveryMethods": ["WEB", "EMAIL", "MICROSOFT_TEAMS"], "sendingDelayInSec": 0}}
    ann.post("/api/notification/request/preview?recipientsPreviewSize=5", data=request, says="It's")
    sent = ann.post("/api/notification/request", data=request).json()["id"]["id"]
    end = time.time() + 60
    while (now := ann.get(f"/api/notification/request/{sent}").json())["status"] != "SENT":
        assert time.time() < end, now
        time.sleep(1)
    assert not now["stats"].get("errors") and now["stats"]["sent"]["MICROSOFT_TEAMS"] == 2, now
    product.hears("mail", "Subject: Tea; it's ready")
    ann.get("/api/notifications?pageSize=10&page=0&unreadOnly=true&deliveryMethod=WEB", says="It's ann@shop.example & a < b")

    product.does("asks a model on a machine inside")
    for place in ("shop.thingsboard.example", shop):
        model = {"provider": "OLLAMA", "providerConfig": {"baseUrl": f"http://{place}", "auth": {"type": "NONE"}}, "modelId": "tea", "timeoutSeconds": 20, "maxRetries": 0}
        ann.post("/api/ai/model/chat", data={"systemMessage": "You're a cook.", "userMessage": {"contents": [{"contentType": "TEXT", "text": "Is it's a word? a < b"}]}, "chatModelConfig": model}, says="It's warm")
    ann.post("/api/ai/model", data={"name": "Tea; it's ours", "configuration": model})

    product.does("draws a page with a part of its own, and takes it to another shop")
    image = ann.post("/api/image", files={"file": ("cup's.gif", "image/gif", GIF), "title": SHOP}).json()
    assert product.user().get(f"/api/images/public/{image['publicResourceKey']}").body == GIF
    bundle = ann.post("/api/widgetsBundle", data={"title": "Kettles; it's ours", "description": WORDS, "image": image["link"]}).json()
    widget = ann.post("/api/widgetType", data={"name": "Kettle's face", "description": WORDS, "tags": ["tea", "it's"], "descriptor": WIDGET}).json()
    ann.post(f"/api/widgetsBundle/{bundle['id']['id']}/widgetTypes", data=[widget["id"]["id"]])
    module = b"// it's a module\nexport function greet(name) { return `It's ${name}`; }\n"
    ann.post("/api/resource/upload", files={"file": ("greet.js", "text/javascript", module), "title": "Greet; it's ours", "resourceType": "JS_MODULE", "resourceSubType": "MODULE"})
    source = {"type": "entity", "name": "", "entityAliasId": "one", "dataKeys": [{"name": "temperature", "type": "timeseries", "label": "It's °C", "color": "#c33", "settings": {}, "postFuncBody": "return value > 80 ? \"it's \" + value : value;", "usePostProcessing": True}]}
    page = {"title": f"{SHOP}: a < b", "configuration": {"description": WORDS, "widgets": {"w": {"typeFullFqn": f"tenant.{widget['fqn']}", "type": "latest", "sizeX": 6, "sizeY": 4, "config": {
        "datasources": [source], "title": "Kettle's face", "settings": {"cardHtml": "<h1 onclick=\"alert('It is ${temperature}')\">50% off</h1>"}, "actions": {"headerButton": [{"id": "a", "name": "Tell", "icon": "send", "type": "custom", "customFunction": "$injector.get('alarmService'); alert(\"It's told\");"}]}}}},
        "states": {"default": {"name": "Kettles", "root": True, "layouts": {"main": {"widgets": {"w": {"sizeX": 6, "sizeY": 4, "row": 0, "col": 0}}, "gridSettings": {"columns": 24, "backgroundImageUrl": image["link"]}}}}},
        "entityAliases": {"one": {"id": "one", "alias": "Kettles", "filter": {"type": "deviceType", "deviceTypes": ["tea; hot"], "deviceNameFilter": "", "resolveMultiple": True}}}, "timewindow": {"realtime": {"timewindowMs": 60000}},
        "settings": {"dashboardCss": ".tb-widget > b { color: red; }", "stateControllerId": "entity"}}}
    dashboard = ann.post("/api/dashboard", data=page).json()["id"]["id"]
    out = ann.get(f"/api/dashboard/{dashboard}?includeResources=true").json()
    assert out["configuration"]["description"] == WORDS, out["configuration"]["description"]
    again = ann.post("/api/dashboard", data={**{key: out[key] for key in ("title", "configuration", "resources") if key in out}, "title": "Brought back; it's a copy"}).json()["id"]["id"]
    ann.ask("DELETE", f"/api/dashboard/{again}")
    copy = {key: value for key, value in ann.get(f"/api/ruleChain/{chain['id']['id']}/metadata").json().items() if key not in ("ruleChainId", "version")}
    other = ann.post("/api/ruleChain", data={"name": "Brought back; it's a copy", "type": "CORE"}).json()
    for each in copy["nodes"]:
        each.pop("id"), each.pop("ruleChainId", None)
    ann.post("/api/ruleChain/metadata", data={**copy, "ruleChainId": other["id"]}, says="Where is it?")
    ann.ask("DELETE", f"/api/ruleChain/{other['id']['id']}")

    product.does("brings many kettles at once, searches, sorts and watches them live")
    table = f'name,type,label,limit\nCup 1,"tea; hot","{SHOP}",70\nCup 2,"tea; hot","a < b; 50% off",71\n'
    ann.post("/api/device/bulk_import", data={"file": table, "mapping": {"columns": [{"type": "NAME"}, {"type": "TYPE"}, {"type": "LABEL"}, {"type": "SERVER_ATTRIBUTE", "key": "limit"}], "delimiter": ",", "header": True, "update": False}}, says='"created":2')
    found = ann.get("/api/tenant/devices?pageSize=2&page=0&sortProperty=name&sortOrder=ASC&textSearch=" + urllib.parse.quote(SHOP)).json()
    assert [each["name"] for each in found["data"]] == ["Cup 1", "Kettle 1"] and found["totalElements"] == 3, found
    asked = {"entityFilter": {"type": "deviceType", "deviceTypes": ["tea; hot"], "deviceNameFilter": "C"}, "entityFields": [{"type": "ENTITY_FIELD", "key": "name"}, {"type": "ENTITY_FIELD", "key": "label"}], "latestValues": [{"type": "SERVER_ATTRIBUTE", "key": "limit"}],
             "keyFilters": [{"key": {"type": "SERVER_ATTRIBUTE", "key": "limit"}, "valueType": "NUMERIC", "predicate": {"type": "NUMERIC", "operation": "GREATER", "value": {"defaultValue": 70}}}],
             "pageLink": {"pageSize": 10, "page": 0, "textSearch": "50% off", "sortOrder": {"key": {"type": "SERVER_ATTRIBUTE", "key": "limit"}, "direction": "DESC"}}}
    assert ann.post("/api/entitiesQuery/find", data=asked).json()["totalElements"] == 1
    line = product.user().line("/api/ws")
    line.says(json.dumps({"authCmd": {"cmdId": 0, "token": ann.headers["X-Authorization"].split()[1]}, "cmds": [{"type": "TIMESERIES", "entityType": "DEVICE", "entityId": kettles["Kettle 1"]["id"], "scope": "LATEST_TELEMETRY", "cmdId": 1}]}))
    line.hears("temperature")
    kettle.post("/api/v1/Kettle1Green2026/telemetry", data={"temperature": 47})
    line.hears("47")
    line.close()

    product.does("lets a guest and a customer see the kettles, and goes home")
    customer = ann.post("/api/customer", data={"title": "Tea & Co; it's ours", "address": "1 O'Connell St", "additionalInfo": {"description": WORDS}}).json()["id"]
    joins(ann, "carl@customer.example", "CUSTOMER_USER", customerId=customer)
    ann.post(f"/api/customer/{customer['id']}/device/{kettles['Kettle 1']['id']}")
    ann.post(f"/api/customer/{customer['id']}/dashboard/{dashboard}")
    carl = comes("carl@customer.example", "Green-cups-2026")
    carl.get(f"/api/dashboard/{dashboard}", says="Kettle's face")
    carl.get(f"/api/customer/{customer['id']}/devices?pageSize=10&page=0&textSearch=" + urllib.parse.quote("O'Brien"), says="Kettle 1")
    carl.post("/api/ruleChain", data={"name": "mine", "type": "CORE"}, expect=403)
    public = ann.post(f"/api/customer/public/dashboard/{dashboard}").json()["assignedCustomers"]
    guest = next(each for each in public if each["public"])["customerId"]["id"]
    token = product.user().post("/api/auth/login/public", data={"publicId": guest}).json()["token"]
    product.user(**{"X-Authorization": f"Bearer {token}"}).get(f"/api/dashboard/{dashboard}", says="Kettle's face")
    carl.post("/api/auth/changePassword", data={"currentPassword": "Green-cups-2026", "newPassword": "Greener; it's 2027"})
    comes("carl@customer.example", "Greener; it's 2027").post("/api/auth/logout")
    ann.post("/api/auth/logout")
    ann.get("/api/auth/user", expect=401)

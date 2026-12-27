"""openHAB: the house of a shop, with a stove that has a web server."""
import base64
import hashlib
import json
import re
import time
import urllib.parse

SHOP = "O'Brien & Sons"
WORD = "Sh0p; it's new"

STOVE = {"/state": '{"heat": 81.5, "on": true, "says": "it is hot; 50% on"}', "/on": '{"on": true}'}

# The language that openHAB brings along.
BREW = """// It's time for tea; let's see how hot it is.
val heat = (Heat.state as DecimalType).doubleValue
var String word = if (heat > 80) "hot" else 'cold'
if (heat >= 60 && heat < 100) {
    Note.postUpdate("it's " + word + " at " + Math::round(heat) + "; for O'Brien & Sons")
}
val answer = sendHttpGetRequest("http://stove.openhab.example/on", 5000)
val day = executeCommandLine(Duration.ofSeconds(5), "sh", "-c", "echo it is $(date +%Y); uname")
logInfo("tea", "{} and {}", answer, day)
Day.postUpdate(day)
"""

TEA = """package shop;
import org.openhab.core.transform.TransformationService;

/** Puts a value into a sentence. */
public class Tea implements TransformationService {
  @Override public String transform(String sentence, String value) {
    return sentence.replace("%s", value) + ", it's " + value.length() + " letters long";
  }
}
"""

MANIFEST = """Manifest-Version: 1.0
Bundle-ManifestVersion: 2
Bundle-Name: Tea
Bundle-SymbolicName: shop.tea
Bundle-Version: 1.0.0
Import-Package: org.openhab.core.transform
Service-Component: OSGI-INF/shop.Tea.xml
"""

COMPONENT = """<?xml version="1.0" encoding="UTF-8"?>
<scr:component xmlns:scr="http://www.osgi.org/xmlns/scr/v1.3.0" name="shop.Tea">
  <property name="openhab.transform" value="TEA"/>
  <service><provide interface="org.openhab.core.transform.TransformationService"/></service>
  <implementation class="shop.Tea"/>
</scr:component>
"""


def signs_in(user, name, word, scope="admin", is_first=False, **more):
    """What the page of openHAB does: it asks for a code, proves that it was the one who asked, and gets a token."""
    proof = "it-is-a-long-word-that-nobody-else-knows-0123456789"
    here = user.base
    asked = {"response_type": "code", "client_id": here, "redirect_uri": here, "scope": scope, "code_challenge_method": "S256", "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(proof.encode()).digest()).decode().rstrip("=")}
    hidden = dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)"', user.get("/auth?" + urllib.parse.urlencode(asked)).text))
    answer = user.post("/auth", form={**hidden, "username": name, "password": word, "password_repeat": word if is_first else ""}, expect=(200, 302), **more)
    if answer.status == 200:
        return answer.text
    code = urllib.parse.parse_qs(urllib.parse.urlsplit(answer.headers["Location"]).query)["code"][0]
    given = user.post("/rest/auth/token?useCookie=true", form={"grant_type": "authorization_code", "client_id": here, "redirect_uri": here, "code": code, "code_verifier": proof}).json()
    user.headers["Authorization"] = "Bearer " + given["access_token"]
    return given["refresh_token"]


def install_channels(product, admin):
    """The install requests return before the services are registered. Wait for each before installing the next."""
    end = time.monotonic() + 200
    admin.post("/rest/addons/transformation-jsonpath/install")
    while "JSONPATH" not in admin.get("/rest/transformations/services").json():
        assert time.monotonic() < end, "the JSONPATH transformation did not start"
        product.pause(1)
    admin.post("/rest/addons/binding-http/install")
    while "http:url" not in admin.get("/rest/thing-types").text:
        assert time.monotonic() < end, "the HTTP binding did not start"
        product.pause(2)


def use(product):
    stove = product.site("stove", STOVE)
    product.machine("store", "nginx:1.31.11-alpine-slim")
    product.machine("workshop", "eclipse-temurin:21", "sleep", "infinity")
    product.start("openhab/openhab:5.3.0", 8080, ready="/auth", java="EXTRA_JAVA_OPTS")
    product.wait("/rest/")
    # Its pages come and go while the last parts start.
    product.pause(10)
    ann, cleo, guest = product.user(), product.user(), product.user()

    def becomes(user, name, says, seconds=60):
        """Waits until something in the house has this state."""
        end = time.time() + seconds
        while says not in (now := user.get(f"/rest/items/{name}/state").text):
            if time.time() > end:
                raise AssertionError(f"{name} is {now}, not {says}. Its log ends with:\n" + product.within("", "tail", "-n", "40", "/openhab/userdata/logs/openhab.log"))
            product.pause(1)

    product.does("lets people in")
    signs_in(ann, "ann", WORD, is_first=True)
    assert "Please try again" in signs_in(product.user(), "ann", "it's wrong")
    product.within("", "/openhab/runtime/bin/client", "-p", "habopen", "openhab:users add cleo cl30-pass user")
    ticket = signs_in(cleo, "cleo", "cl30-pass", scope="user")
    cleo.get("/rest/things", expect=(401, 403))
    guest.get("/rest/things", expect=401)
    product.program(Authorization="Bearer it.is.wrong").get("/rest/things", expect=401)

    product.does("knows what is in the house")
    ann.put("/rest/services/org.openhab.i18n/config", data={"language": "en", "region": "US", "timezone": "Asia/Tokyo", "location": "36.4,136.6"})
    things = [{"name": "Kitchen", "type": "Group", "label": f"The kitchen of {SHOP}", "category": "kitchen", "tags": ["Kitchen"], "groupNames": []},
              {"name": "Heat", "type": "Number", "label": "How hot, a < b [%.1f °C]", "tags": ["Measurement"], "groupNames": ["Kitchen"]}, {"name": "Stove", "type": "Switch", "label": "The stove; 50% on", "groupNames": ["Kitchen"]},
              {"name": "Note", "type": "String", "label": "It's a <b>note</b>", "groupNames": ["Kitchen"]}, {"name": "Day", "type": "String", "label": "Today", "groupNames": []}]
    ann.put("/rest/items", data=things)
    ann.put("/rest/items/Note/metadata/shop", data={"value": f"for {SHOP}; it's new", "config": {"where": "C:\\Program Files\\x or ../shop", "how": "Select it from our list", "who": "${name}"}})
    cleo.post("/rest/items/Stove", data=b"ON", headers={"Content-Type": "text/plain"})
    cleo.put("/rest/items/Note/state", data="it's late; 50% off, a < b & more".encode(), headers={"Content-Type": "text/plain"}, expect=(200, 202))
    becomes(cleo, "Note", "it's late; 50% off, a < b & more")
    cleo.get("/rest/items?" + urllib.parse.urlencode({"type": "Number", "tags": "Measurement", "metadata": ".*", "recursive": "true", "fields": "name,label,state"}), says="How hot")
    cleo.put("/rest/items/Mine", data={"name": "Mine", "type": "String"}, expect=(401, 403))
    page = {"uid": "kitchen", "component": "oh-layout-page", "config": {"label": f"Kitchen of {SHOP}", "visible": "=items.Stove.state === 'ON' && user.name !== \"it's nobody\""}, "tags": [], "props": {}, "slots": {"default": [
        {"component": "oh-block", "config": {"title": "a < b"}, "slots": {"default": [{"component": "Label", "config": {"text": "=(items.Heat.state * 1.8 + 32).toFixed(1) + ' °F; it\\'s <b>hot</b>'"}}]}}]}}
    ann.post("/rest/ui/components/ui:page", data=page)
    cleo.get("/rest/ui/components/ui:page/kitchen", says="toFixed(1)")
    ann.put("/rest/transformations/config:map:say", data={"uid": "config:map:say", "label": "It's how we say it", "type": "map", "configuration": {"function": "ON=it's on; at last\nOFF=off\n=nobody knows"}})
    ann.get("/rest/transformations/config:map:say", says="at last")

    product.does("talks to the stove")
    install_channels(product, ann)
    for name, where in (("byname", "stove.openhab.example"), ("bynumber", stove)):
        channels = [{"uid": f"http:url:{name}:heat", "id": "heat", "channelTypeUID": "http:number", "itemType": "Number", "kind": "STATE", "properties": {}, "defaultTags": [], "label": "It's how hot", "configuration": {"stateExtension": "state", "stateTransformation": ["JSONPATH:$.heat"], "mode": "READONLY"}},
                    {"uid": f"http:url:{name}:says", "id": "says", "channelTypeUID": "http:string", "itemType": "String", "kind": "STATE", "properties": {}, "defaultTags": [], "label": "What it says", "configuration": {"stateExtension": "state", "stateTransformation": ["JSONPATH:$.says"]}}]
        ann.post("/rest/things", data={"UID": f"http:url:{name}", "ID": name, "thingTypeUID": "http:url", "label": f"The stove of {SHOP}, {name}", "location": "a < b", "configuration": {
            "baseURL": f"http://{where}/", "refresh": 5, "timeout": 3000, "stateMethod": "GET", "commandMethod": "GET", "contentType": "application/json", "ignoreSSLErrors": False, "headers": ["X-For=O'Brien"]}, "channels": channels})
    ann.put("/rest/links/Heat/http:url:byname:heat", data={"itemName": "Heat", "channelUID": "http:url:byname:heat", "configuration": {}})
    ann.put("/rest/links/Day/http:url:bynumber:says", data={"itemName": "Day", "channelUID": "http:url:bynumber:says", "configuration": {}})
    becomes(cleo, "Heat", "81.5")
    becomes(cleo, "Day", "it is hot; 50% on")
    ann.ask("DELETE", "/rest/links/Day/http:url:bynumber:says")

    product.does("does things by itself")
    rule = {"uid": "brew", "name": f"Tea for {SHOP}; it's four", "description": "a < b", "tags": ["tea"], "configuration": {}, "conditions": [],
            "triggers": [{"id": "1", "type": "timer.GenericCronTrigger", "configuration": {"cronExpression": "0/20 * * * * ? *"}}, {"id": "2", "type": "core.ItemStateChangeTrigger", "configuration": {"itemName": "Stove", "state": "OFF"}}],
            "actions": [{"id": "3", "type": "script.ScriptAction", "configuration": {"type": "application/vnd.openhab.dsl.rule", "script": BREW}}]}
    ann.post("/rest/rules", data=rule)
    ann.post("/rest/rules/brew/runnow", data={})
    becomes(cleo, "Note", "it's hot at 82; for O'Brien & Sons")
    becomes(cleo, "Day", f"it is {time.strftime('%Y')}")
    cleo.put("/rest/items/Day/state", data=b"cleared", headers={"Content-Type": "text/plain"}, expect=(200, 202))
    becomes(cleo, "Day", f"it is {time.strftime('%Y')}", seconds=45)
    product.hears("stove", "GET /on")
    ann.put("/rest/rules/brew", data=rule | {"triggers": rule["triggers"][1:]})
    ann.get("/rest/rules?" + urllib.parse.urlencode({"tags": "tea", "summary": "true"}), says="four")

    product.does("takes an add-on from a store inside")
    classes = "/openhab/runtime/system/org/openhab/core/bundles/org.openhab.core.transform"
    library = product.within("", "sh", "-c", f"ls {classes}/*/*.jar").split()[0]
    product.within("workshop", "sh", "-c", "mkdir -p /made && cat > /made/core.jar", stdin=product.fetch(library))
    product.within("workshop", "sh", "-c", "cat > /made/Tea.java", stdin=TEA.encode())
    made = base64.b64decode(product.within("workshop", "sh", "-c", "cd /made && javac -d out -cp core.jar Tea.java && base64 out/shop/Tea.class"))
    addon = product.packed({"META-INF/MANIFEST.MF": MANIFEST, "OSGI-INF/shop.Tea.xml": COMPONENT, "shop/Tea.class": made})
    shelf = [{"uid": "transformation-tea", "id": "tea", "type": "transformation", "description": f"It's from {SHOP}; a < b", "title": "Tea", "link": "http://store.openhab.example/", "version": "1.0.0", "maturity": "stable", "content_type": "application/vnd.openhab.bundle",
              "url": "http://store.openhab.example/tea-1.0.0.jar", "author": SHOP}]
    for name, content in (("tea-1.0.0.jar", addon), ("addons.json", json.dumps(shelf).encode())):
        product.within("store", "sh", "-c", f"base64 -d > /usr/share/nginx/html/{name}", stdin=base64.b64encode(content))
    ann.put("/rest/services/org.openhab.jsonaddonservice/config", data={"urls": "http://store.openhab.example/addons.json", "showUnstable": True})
    end = time.time() + 60
    while "transformation-tea" not in ann.get("/rest/addons?serviceId=json").text:
        assert time.time() < end, "it does not see what the store has"
        product.pause(1)
    ann.post("/rest/addons/json:transformation-tea/install?serviceId=json")
    while "TEA" not in ann.get("/rest/transformations/services").text:
        assert time.time() < end, "the add-on did not come"
        product.pause(1)
    thing = ann.get("/rest/things/http:url:bynumber").json()
    next(each for each in thing["channels"] if each["id"] == "says")["configuration"]["stateTransformation"].append("TEA:The stove of O'Brien says: %s")
    ann.put("/rest/things/http:url:bynumber", data={name: thing[name] for name in ("UID", "thingTypeUID", "label", "location", "configuration", "properties", "channels")})
    ann.put("/rest/links/Note/http:url:bynumber:says", data={"itemName": "Note", "channelUID": "http:url:bynumber:says", "configuration": {}})
    becomes(cleo, "Note", "The stove of O'Brien says: it is hot; 50% on, it's 17 letters long")
    ann.post("/rest/addons/json:transformation-tea/uninstall?serviceId=json")
    cleo.post("/rest/auth/logout", form={"refresh_token": ticket})
    cleo.post("/rest/auth/token", form={"grant_type": "refresh_token", "client_id": cleo.base, "redirect_uri": cleo.base, "refresh_token": ticket}, expect=400)

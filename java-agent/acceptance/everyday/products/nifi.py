"""NiFi: moves data from machine to machine and changes it on the way, as its people draw it in the browser."""
import json
import urllib.parse
import urllib.request

NEW = {"version": 0}
PLACE = {"x": 0, "y": 0}
GOODS = '[{"name": "O\'Brien\'s tea", "size": 5, "note": "a < b; 50% off -- today | only"}, {"name": "pots", "size": 2, "note": "${name}"}]'
SCRIPT = """def file = session.get()
if (file == null) return
def words = new StringBuilder()
session.read(file, { stream -> words << stream.getText('UTF-8') } as org.apache.nifi.processor.io.InputStreamCallback)
file = session.putAttribute(file, 'greeting', "it's ${words.length() > 3 ? 'open' : 'closed'} & <b>today</b>")
session.transfer(file, REL_SUCCESS)
"""
PROCESSOR = """package company;
import org.apache.nifi.processor.*;
@org.apache.nifi.annotation.documentation.CapabilityDescription("Says hello, and what's new")
public class Greeting extends AbstractProcessor {
  private static final Relationship DONE = new Relationship.Builder().name("success").build();
  public java.util.Set<Relationship> getRelationships() { return java.util.Set.of(DONE); }
  public void onTrigger(ProcessContext context, ProcessSession session) {
    session.transfer(session.putAttribute(session.create(), "greeting", "it's open"), DONE);
  }
}
"""
ABOUT = """<extensionManifest><groupId>com.company</groupId><artifactId>greeting-nar</artifactId><version>1.0</version><systemApiVersion>2.0.0</systemApiVersion>
  <extensions><extension><name>company.Greeting</name><type>PROCESSOR</type><description>Says hello, and what's new</description><tags/></extension></extensions></extensionManifest>
"""


def use(product):
    database = product.machine("database", "postgres:18-alpine", env={"POSTGRES_USER": "flows", "POSTGRES_PASSWORD": "company-1", "POSTGRES_DB": "shop"})
    shop = product.site("shop", {"/orders": '{"status": "ok"}'})
    mail = product.mail("mail")
    with urllib.request.urlopen("https://repo1.maven.org/maven2/org/postgresql/postgresql/42.7.8/postgresql-42.7.8.jar", timeout=60) as reply:
        driver = reply.read()
    product.within("database", "psql", "-U", "flows", "-d", "shop", "-c", "CREATE TABLE IF NOT EXISTS goods (name text, size int); INSERT INTO goods VALUES ('O''Brien', 5), ('pots', 2)")
    # It wants to be called by its name.
    product.start("apache/nifi:2.13.0", 8443, scheme="https", ready="/nifi/", status=400,
                  env={"SINGLE_USER_CREDENTIALS_USERNAME": "ann.lee", "SINGLE_USER_CREDENTIALS_PASSWORD": "Green-cups-2026", "NIFI_WEB_PROXY_HOST": "nifi.company.example:8443", "NIFI_WEB_HTTPS_HOST": "0.0.0.0"})
    admin = product.user(Host="nifi.company.example:8443")
    while admin.get("/nifi-api/authentication/configuration", expect=range(200, 600)).status != 200:
        product.pause(1)

    product.does("lets its administrator in, who mistypes the password first")
    admin.post("/nifi-api/access/token", form={"username": "ann.lee", "password": "Green-cups-2025"}, expect=400)
    admin.headers["Authorization"] = "Bearer " + admin.post("/nifi-api/access/token", form={"username": "ann.lee", "password": "Green-cups-2026"}, expect=201).text
    root = admin.get("/nifi-api/flow/process-groups/root").json()["processGroupFlow"]["id"]

    product.does("gets a driver for the database, and words that all flows share")
    shared = admin.post("/nifi-api/parameter-contexts", data={"revision": NEW, "component": {"name": "O'Brien & Sons", "parameters": [{"parameter": {"name": "shop", "sensitive": False, "value": "It's a < b"}}]}}).json()
    asset = admin.post(f"/nifi-api/parameter-contexts/{shared['id']}/assets", data=driver, headers={"Content-Type": "application/octet-stream", "Filename": "postgresql-42.7.8.jar"}).json()["asset"]
    change = {"revision": shared["revision"], "id": shared["id"], "component": {"id": shared["id"], "parameters": [{"parameter": {"name": "driver", "sensitive": False, "referencedAssets": [{"id": asset["id"], "name": asset["name"]}]}}]}}
    asked = admin.post(f"/nifi-api/parameter-contexts/{shared['id']}/update-requests", data=change).json()["request"]
    while not (asked := admin.get(f"/nifi-api/parameter-contexts/{shared['id']}/update-requests/{asked['requestId']}").json()["request"])["complete"]:
        product.pause(1)
    assert not asked.get("failureReason"), asked["failureReason"]
    product.does("gets a processor that the company wrote")
    code = product.packed({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", "META-INF/services/org.apache.nifi.processor.Processor": "company.Greeting\n", **product.compiled({"Greeting.java": PROCESSOR}, "/opt/nifi/nifi-current/lib/*.jar")})
    brought = product.packed({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nNar-Id: greeting-nar\nNar-Group: com.company\nNar-Version: 1.0\n", "META-INF/docs/extension-manifest.xml": ABOUT, "META-INF/bundled-dependencies/greeting-1.0.jar": code})
    nar = admin.post("/nifi-api/controller/nar-manager/nars/content", data=brought, headers={"Content-Type": "application/octet-stream", "Filename": "greeting-nar-1.0.nar"}).json()["narSummary"]
    while not (nar := admin.get(f"/nifi-api/controller/nar-manager/nars/{nar['identifier']}").json()["narSummary"])["installComplete"]:
        product.pause(1)
    assert nar["state"] == "Installed", nar
    assert admin.get(f"/nifi-api/controller/nar-manager/nars/{nar['identifier']}/content").body == brought

    product.does("draws how orders are changed and sent on")
    group = admin.post(f"/nifi-api/process-groups/{root}/process-groups", data={"revision": NEW, "component": {"name": "Orders of O'Brien & Sons", "position": PLACE, "parameterContext": {"id": shared["id"]}}}).json()["id"]
    kinds = {kind["type"].rsplit(".", 1)[1]: {"type": kind["type"], "bundle": kind["bundle"]} for path, name in (("processor-types", "processorTypes"), ("controller-service-types", "controllerServiceTypes"))
             for kind in admin.get(f"/nifi-api/flow/{path}").json()[name]}

    def serves(kind, settings):
        """Something that several processors use, switched on."""
        made = admin.post(f"/nifi-api/process-groups/{group}/controller-services", data={"revision": NEW, "component": {**kinds[kind], "name": kind, "properties": settings}}).json()
        while (now := admin.get(f"/nifi-api/controller-services/{made['id']}").json())["component"]["validationStatus"] == "VALIDATING":
            product.pause(1)
        assert now["component"]["validationStatus"] == "VALID", now["component"]["validationErrors"]
        admin.put(f"/nifi-api/controller-services/{made['id']}/run-status", data={"revision": now["revision"], "state": "ENABLED"})
        while admin.get(f"/nifi-api/controller-services/{made['id']}").json()["component"]["state"] != "ENABLED":
            product.pause(1)
        return made["id"]

    def works(kind, settings, ends=(), every="0 sec"):
        """A processor. Nobody asks for what leaves it by `ends`."""
        return admin.post(f"/nifi-api/process-groups/{group}/processors", data={"revision": NEW, "component": {
            **kinds[kind], "name": kind, "position": PLACE, "config": {"properties": settings, "autoTerminatedRelationships": list(ends), "schedulingPeriod": every}}}).json()["id"]

    def leads(*steps):
        """Draws a line from each processor to the next. Between them stands by which way out."""
        for source, way, target in zip(steps[::2], steps[1::2], steps[2::2]):
            admin.post(f"/nifi-api/process-groups/{group}/connections", data={"revision": NEW, "component": {
                "source": {"id": source, "groupId": group, "type": "PROCESSOR"}, "destination": {"id": target, "groupId": group, "type": "PROCESSOR"}, "selectedRelationships": [way]}})

    reads, writes = serves("JsonTreeReader", {}), serves("JsonRecordSetWriter", {})
    send = {"HTTP Method": "POST", "Request Content-Type": "application/json"}
    lost = ("Failure", "No Retry", "Retry", "Response")
    letter = {"SMTP Hostname": mail, "SMTP Auth": "false", "From": "flows@company.example", "To": "ann@company.example", "Subject": "${greeting}: #{shop}", "Message": "It's a < b; 50% off -- ${filename}", "Attach File": "true"}
    leads(works("GenerateFlowFile", {"Custom Text": GOODS, "Mime Type": "application/json"}, every="1 hour"), "success",
          works("UpdateAttribute", {"filename": "goods-${now():format('yyyy')}-${UUID():substring(0, 8)}.json", "kind": "${literal(\"It's\"):replaceAll('[^A-Za-z]', '_'):toLower()}"}), "success",
          works("JoltTransformJSON", {"Jolt Specification": '[{"operation": "shift", "spec": {"*": {"name": "[&1].name", "size": "[&1].size"}}}]'}, ("failure",)), "success",
          works("QueryRecord", {"Record Reader": reads, "Record Writer": writes, "big": "SELECT name, size FROM FLOWFILE WHERE size > 3 AND name LIKE 'O''B%'"}, ("failure", "original")), "big",
          works("EvaluateJsonPath", {"Destination": "flowfile-attribute", "first": "$[0]['name']"}, ("failure", "unmatched")), "matched",
          works("ExecuteScript", {"Script Engine": "Groovy", "Script Body": SCRIPT}, ("failure",)), "success",
          works("ReplaceText", {"Evaluation Mode": "Entire text", "Replacement Value": '{"all": $1, "from": "${greeting}"}'}, ("failure",)), "success",
          works("ExecuteStreamCommand", {"Command Path": "sh", "Command Arguments": "-c;tr a-z A-Z | head -c 500", "Argument Delimiter": ";"}, ("nonzero status", "original")), "output stream",
          works("RouteOnAttribute", {"open": "${greeting:contains(\"it's\"):and(${filename:endsWith('.json')})}"}, ("unmatched",)), "open",
          works("InvokeHTTP", {**send, "HTTP URL": f"http://{shop}/orders?by=number&kind=${{kind:urlEncode()}}"}, lost), "Original",
          works("InvokeHTTP", {**send, "HTTP URL": "http://shop.nifi.example/orders?by=name&from=${greeting:urlEncode()}"}, lost), "Original",
          works("PutFile", {"Directory": "/opt/nifi/nifi-current/out/${kind}"}, ("failure",)), "success",
          works("PutEmail", letter, ("failure", "success")))
    works("Greeting", {}, ("success",), every="1 hour")
    works("ExecuteProcess", {"Command": "date", "Command Arguments": "+%Y"}, ("success",), every="1 hour")

    product.does("draws how visitors get answers from the database")
    pool = serves("DBCPConnectionPool", {"Database Connection URL": f"jdbc:postgresql://{database}:5432/shop", "Database Driver Class Name": "org.postgresql.Driver", "Database Driver Locations": "#{driver}", "Database User": "flows",
                                         "Password": "company-1", "Validation Query": "SELECT 1"})
    asks = serves("StandardHttpContextMap", {})
    leads(works("HandleHttpRequest", {"Listening Port": "9095", "HTTP Context Map": asks}), "success",
          works("ExecuteSQLRecord", {"Database Connection Pooling Service": pool, "Record Writer": writes, "SQL Query": "SELECT name, size FROM goods WHERE name = '${http.query.param.name:replace(\"'\", \"''\")}' OR size > 4"}, ("failure",)), "success",
          works("HandleHttpResponse", {"HTTP Status Code": "200", "HTTP Context Map": asks}, ("success", "failure")))

    # Finding 22: NiFi puts its import lines before the Groovy script, and the request names a class of the same package.
    product.does("starts all that")
    admin.put(f"/nifi-api/flow/process-groups/{group}", data={"id": group, "state": "RUNNING"})
    product.hears("shop", "POST /orders?by=number&kind=it_s")
    product.hears("shop", "POST /orders?by=name&from=it%27s")
    product.hears("mail", "Subject: it's open")
    product.within("", "sh", "-c", 'grep "O\'BRIEN" /opt/nifi/nifi-current/out/it_s/goods-*.json')

    # Finding 23: the driver's question about the columns holds the first letters of "SELECT 1", the test query.
    product.does("answers visitors")
    visitor = product.program()
    door = f"http://{urllib.parse.urlsplit(product.base).hostname}:9095"
    for name in ("O'Brien", "a < b; 50% off", "SELECT 1", "x' OR 'a' = 'a"):
        visitor.get(f"{door}/goods?" + urllib.parse.urlencode({"name": name}), says="Brien")

    product.does("copies the drawing")
    drawn = admin.get(f"/nifi-api/process-groups/{group}/download?includeReferencedServices=true").body
    admin.post(f"/nifi-api/process-groups/{root}/process-groups/upload", files={"groupName": "A copy", "positionX": "100", "positionY": "100", "clientId": "ann", "disconnectedNodeAcknowledged": "false", "file": ("orders.json", "application/json", drawn)}, says="A copy")
    said = admin.get(f"/nifi-api/flow/process-groups/{group}").json()["processGroupFlow"]["flow"]["processors"]
    complaints = [bulletin["bulletin"]["message"] for each in said for bulletin in each.get("bulletins", []) if "bulletin" in bulletin]
    assert not complaints, json.dumps(complaints)[:900]

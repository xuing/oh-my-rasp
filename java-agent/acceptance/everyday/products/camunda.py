"""Camunda 7, the distribution called Run: processes with forms, scripts, calls to a machine inside, a clock and a table of rules."""
import json
import time

# As its handbook says: connectors go into userlib and are switched on in the configuration, and so is the login of its API.
RELEASE = "https://downloads.camunda.cloud/release/camunda-bpm/run/7.24/camunda-bpm-run-7.24.0.tar.gz"
CENTRAL = "https://repo.maven.apache.org/maven2/org/camunda"
START = f"""mkdir /camunda && cd /camunda && curl -sfL {RELEASE} | tar xz && cd configuration/userlib &&
for it in connect/camunda-connect-core connect/camunda-connect-connectors-all bpm/camunda-engine-plugin-connect; do curl -sfLO {CENTRAL}/$it/7.24.0/$(basename $it)-7.24.0.jar; done && cd ../.. &&
sed -i 's/^  run:$/  run:\\n    auth.enabled: true\\n    process-engine-plugins:\\n      - plugin-class: org.camunda.connect.plugin.impl.ConnectProcessEnginePlugin/' configuration/default.yml &&
exec ./start.sh --webapps --rest --example"""
ORDER = """<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:camunda="http://camunda.org/schema/1.0/bpmn" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" id="orders" targetNamespace="http://company.example/orders" exporter="Camunda Modeler" exporterVersion="5.40.0">
  <bpmn:process id="order" name="Orders of O'Brien &amp; Sons; a &lt; b" isExecutable="true" camunda:historyTimeToLive="30">
    <bpmn:documentation>It's 50% off; today only. See ../ or C:\\Program Files\\x and SELECT the best tea.</bpmn:documentation>
    <bpmn:startEvent id="start" camunda:initiator="starter">
      <bpmn:extensionElements><camunda:formData>
        <camunda:formField id="shop" label="Who's asking" type="string" defaultValue="O'Brien &amp; Sons"><camunda:validation><camunda:constraint name="required" /><camunda:constraint name="maxlength" config="60" /></camunda:validation></camunda:formField>
        <camunda:formField id="size" label="Size" type="long" defaultValue="3" />
        <camunda:formField id="kind" label="Kind" type="enum" defaultValue="green"><camunda:value id="green" name="Green; a &lt; b" /><camunda:value id="black" name="Black" /></camunda:formField>
      </camunda:formData></bpmn:extensionElements>
    </bpmn:startEvent>
    <bpmn:sequenceFlow id="f1" sourceRef="start" targetRef="price" />
    <bpmn:businessRuleTask id="price" name="Which price" camunda:decisionRef="price" camunda:mapDecisionResult="singleEntry" camunda:resultVariable="price" />
    <bpmn:sequenceFlow id="f2" sourceRef="price" targetRef="count" />
    <bpmn:scriptTask id="count" name="Count it" scriptFormat="groovy" camunda:resultVariable="total">
      <bpmn:script><![CDATA[
        // It's the price for all; a < b
        import groovy.json.JsonOutput
        def lines = (1..(size as int)).collect { [name: "cup $it", price: price] }
        execution.setVariable("lines", JsonOutput.toJson(lines))
        execution.setVariable("stock", new URL("http://shop.camunda.example/stock").text)
        println "${shop} wants ${lines.size()} on ${new Date().format('yyyy-MM-dd')}"
        lines.sum { it.price }
      ]]></bpmn:script>
    </bpmn:scriptTask>
    <bpmn:sequenceFlow id="f3" sourceRef="count" targetRef="tell" />
    <bpmn:serviceTask id="tell" name="Tell the shop">
      <bpmn:extensionElements><camunda:connector><camunda:inputOutput>
        <camunda:inputParameter name="url">http://SHOP/orders</camunda:inputParameter>
        <camunda:inputParameter name="method">POST</camunda:inputParameter>
        <camunda:inputParameter name="headers"><camunda:map><camunda:entry key="Content-Type">application/json</camunda:entry></camunda:map></camunda:inputParameter>
        <camunda:inputParameter name="payload"><camunda:script scriptFormat="groovy">groovy.json.JsonOutput.toJson([shop: shop, total: total])</camunda:script></camunda:inputParameter>
        <camunda:outputParameter name="answer">${S(response).prop("status").stringValue()}</camunda:outputParameter>
      </camunda:inputOutput><camunda:connectorId>http-connector</camunda:connectorId></camunda:connector></bpmn:extensionElements>
    </bpmn:serviceTask>
    <bpmn:sequenceFlow id="f4" sourceRef="tell" targetRef="many" />
    <bpmn:exclusiveGateway id="many" default="f6" />
    <bpmn:sequenceFlow id="f5" name="Many &gt; 3" sourceRef="many" targetRef="look"><bpmn:conditionExpression xsi:type="bpmn:tFormalExpression">${size &gt; 3 and shop != "Fry's"}</bpmn:conditionExpression></bpmn:sequenceFlow>
    <bpmn:sequenceFlow id="f6" sourceRef="many" targetRef="wait" />
    <bpmn:userTask id="look" name="Look at the order of ${shop}" camunda:assignee="${starter}" camunda:candidateGroups="sellers" camunda:dueDate="${dateTime().plusDays(2).toDate()}">
      <bpmn:extensionElements><camunda:formData><camunda:formField id="right" label="Is it right?" type="boolean" /></camunda:formData>
        <camunda:taskListener event="complete"><camunda:script scriptFormat="groovy">task.execution.setVariable("seen", "by " + task.assignee)</camunda:script></camunda:taskListener></bpmn:extensionElements>
    </bpmn:userTask>
    <bpmn:sequenceFlow id="f7" sourceRef="look" targetRef="wait" />
    <bpmn:intermediateCatchEvent id="wait" name="A moment"><bpmn:timerEventDefinition><bpmn:timeDuration xsi:type="bpmn:tFormalExpression">PT1S</bpmn:timeDuration></bpmn:timerEventDefinition></bpmn:intermediateCatchEvent>
    <bpmn:sequenceFlow id="f8" sourceRef="wait" targetRef="paid" />
    <bpmn:intermediateCatchEvent id="paid" name="Paid"><bpmn:messageEventDefinition messageRef="isPaid" /></bpmn:intermediateCatchEvent>
    <bpmn:sequenceFlow id="f9" sourceRef="paid" targetRef="send" />
    <bpmn:serviceTask id="send" name="Send it" camunda:type="external" camunda:topic="parcels" />
    <bpmn:sequenceFlow id="f10" sourceRef="send" targetRef="end" />
    <bpmn:endEvent id="end" />
  </bpmn:process>
  <bpmn:message id="isPaid" name="is paid" />
</bpmn:definitions>
"""
PRICE = """<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="https://www.omg.org/spec/DMN/20191111/MODEL/" xmlns:camunda="http://camunda.org/schema/1.0/dmn" id="prices" name="Prices" namespace="http://company.example/prices">
  <decision id="price" name="It's the price" camunda:historyTimeToLive="30"><decisionTable id="table" hitPolicy="FIRST">
    <input id="i1" label="Kind"><inputExpression id="e1" typeRef="string"><text>kind</text></inputExpression></input>
    <input id="i2" label="Size"><inputExpression id="e2" typeRef="long"><text>size</text></inputExpression></input>
    <output id="o1" name="price" typeRef="double" />
    <rule id="r1"><inputEntry id="a1"><text>"green"</text></inputEntry><inputEntry id="a2"><text>[1..10]</text></inputEntry><outputEntry id="a3"><text>2.5</text></outputEntry></rule>
    <rule id="r2"><inputEntry id="b1"><text>not("green", "O'Brien's")</text></inputEntry><inputEntry id="b2"><text>&gt; 0</text></inputEntry><outputEntry id="b3"><text>if size > 5 then 3 else 4</text></outputEntry></rule>
    <rule id="r3"><inputEntry id="c1"><text></text></inputEntry><inputEntry id="c2"><text></text></inputEntry><outputEntry id="c3" expressionLanguage="juel"><text>${size * 1.5}</text></outputEntry></rule>
  </decisionTable></decision>
</definitions>
"""


GREETING = """// It's a script of its own: a < b; 50% off
def who = execution.getVariable("shop") ?: "nobody"
// Groovy makes an object of its own of this, and Camunda keeps it as Java writes objects.
execution.setVariable("letter", "Dear ${who}")
return "Good morning, ${who}; it is ${java.time.LocalDate.now().year}".toString()
"""
GREET = """<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:camunda="http://camunda.org/schema/1.0/bpmn" id="greetings" targetNamespace="http://company.example/greet">
  <bpmn:process id="greet" isExecutable="true" camunda:historyTimeToLive="30">
    <bpmn:startEvent id="s" /><bpmn:sequenceFlow id="g1" sourceRef="s" targetRef="say" />
    <bpmn:scriptTask id="say" scriptFormat="groovy" camunda:resource="deployment://greeting.groovy" camunda:resultVariable="said" />
    <bpmn:sequenceFlow id="g2" sourceRef="say" targetRef="divide" />
    <bpmn:scriptTask id="divide" scriptFormat="groovy" camunda:asyncBefore="true" camunda:resultVariable="part"><bpmn:script>12 / parts</bpmn:script></bpmn:scriptTask>
    <bpmn:sequenceFlow id="g3" sourceRef="divide" targetRef="e" /><bpmn:userTask id="e" />
  </bpmn:process>
</bpmn:definitions>
"""


def use(product):
    shop = product.site("shop", {"/orders": '{"status":"it is ordered"}', "/stock": '{"green": 12}'})
    product.start("eclipse-temurin:21", 8080, "bash", "-c", START, ready="/engine-rest/engine", status=(200, 401))

    def login(name, password, app="cockpit", expect=200):
        """Logs in on a page as its own code does it: each change brings the token that the page got as a cookie."""
        user = product.user(Accept="application/json")
        opens = lambda: user.headers.update({"X-XSRF-TOKEN": user.get(f"/camunda/app/{app}/default/", headers={"Accept": "text/html"}).headers["X-XSRF-TOKEN"]})
        opens()
        if user.post(f"/camunda/api/admin/auth/user/default/login/{app}", form={"username": name, "password": password}, expect=expect).status == 200:
            opens()
        return user

    def waits(user, path, *says, seconds=60):
        """Asks until the answer has all of this."""
        end = time.time() + seconds
        while not all(word in (said := user.get(path).text) for word in says):
            assert time.time() < end, said[:2000]
            time.sleep(1)
        return json.loads(said)

    product.does("lets its administrator in, who mistypes the password first, and adds people")
    login("demo", "wrong", expect=401)
    time.sleep(4)  # Camunda lets nobody in for three seconds after a mistake.
    ann = login("demo", "demo", "admin")
    engine = "/camunda/api/engine/engine/default"
    ann.post(f"{engine}/user/create", data={"profile": {"id": "fry", "firstName": "Fry's", "lastName": "O'Brien & Sons; a < b", "email": "fry@company.example"}, "credentials": {"password": "it's <b>; 50% off"}}, expect=204)
    ann.post(f"{engine}/group/create", data={"id": "sellers", "name": "SELECT the sellers; ../", "type": "WORKFLOW"}, expect=204)
    ann.put(f"{engine}/group/sellers/members/fry", data={}, expect=204)
    ann.get(f"{engine}/user?lastNameLike=" + "%25O'Brien%25", says="a < b")

    product.does("draws a process in the Modeler and deploys it")
    modeler = product.program("demo:demo", accept="application/json")
    product.program("nobody:wrong").get("/engine-rest/process-definition", expect=401)
    sent = {"deployment-name": "Orders of O'Brien & Sons", "deployment-source": "Camunda Modeler", "deploy-changed-only": "true", "enable-duplicate-filtering": "true",
            "orders.bpmn": ("orders.bpmn", "application/octet-stream", ORDER.replace("SHOP", shop).encode()), "prices.dmn": ("prices.dmn", "application/octet-stream", PRICE.encode())}
    modeler.ask("POST", "/engine-rest/deployment/create", files=sent, says="Camunda Modeler")
    modeler.post("/engine-rest/decision-definition/key/price/evaluate", data={"variables": {"kind": {"value": "black", "type": "String"}, "size": {"value": 7, "type": "Long"}}}, says="3.0")
    ann.get("/camunda/api/cockpit/plugin/base/default/process-definition/statistics-count?", says="count")
    ann.get(f"{engine}/process-definition/key/order/xml", says="50% off")

    product.does("lets a colleague order, claim his task and finish it")
    fry = login("fry", "it's <b>; 50% off", "tasklist")
    fry.get(f"{engine}/process-definition/key/order/form-variables", says="O'Brien & Sons")
    def order(user, name, size, kind, key):
        return user.post(f"{engine}/process-definition/key/order/submit-form", data={"businessKey": key, "variables": {
            "shop": {"value": name, "type": "String"}, "size": {"value": size, "type": "Long"}, "kind": {"value": kind, "type": "String"}, "note": {"value": "${name} of <b>x</b>; it's 'SELECT' ../", "type": "String"}}}).json()["id"]
    one = order(fry, "O'Brien & Sons", 5, "green", "O'Brien; 1")
    product.hears("shop", "POST /orders")
    product.hears("shop", "GET /stock")
    task = waits(fry, f"{engine}/task?nameLike=" + "%25O'Brien%25", "Look at the order of O'Brien & Sons")[0]
    fry.post(f"{engine}/task/{task['id']}/unclaim", expect=204)
    fry.post(f"{engine}/task/{task['id']}/claim", data={"userId": "fry"}, expect=204)
    fry.post(f"{engine}/task/{task['id']}/comment/create", data={"message": "It's **right**; a < b, 50% off\n\nsee ../ or http://shop.camunda.example/"})
    sent = {"data": ("O'Brien & Sons; list.txt", "text/plain", b"SELECT the best; it's a < b"), "valueType": "File"}
    fry.ask("POST", f"{engine}/task/{task['id']}/variables/list/data", files=sent, expect=204)
    made = fry.post(f"{engine}/filter/create", data={"resourceType": "Task", "name": "It's mine; a < b", "owner": "fry", "query": {"assigneeExpression": "${currentUser()}", "dueBeforeExpression": "${dateTime().plusDays(9)}"},
                    "properties": {"color": "#555555", "description": "SELECT mine -- all of them", "priority": 5, "refresh": True}}).json()["id"]
    fry.post(f"{engine}/filter/{made}/list?firstResult=0&maxResults=15", data={}, says=task["id"])
    fry.post(f"{engine}/task/{task['id']}/submit-form", data={"variables": {"right": {"value": True, "type": "Boolean"}}}, expect=(200, 204))

    product.does("goes on when the clock and a message say so, and lets a worker send the parcel")
    waits(ann, f"{engine}/process-instance/{one}/activity-instances", '"paid"')
    modeler.post("/engine-rest/message", data={"messageName": "is paid", "businessKey": "O'Brien; 1", "processVariables": {"paid": {"value": "by O'Brien; 12.5", "type": "String"}}}, expect=204)
    end, worker = time.time() + 60, {"workerId": "it's the worker", "maxTasks": 5, "asyncResponseTimeout": 10000, "topics": [{"topicName": "parcels", "lockDuration": 10000, "variables": ["shop", "seen", "total"]}]}
    while not (work := modeler.post("/engine-rest/external-task/fetchAndLock", data=worker).json()):
        assert time.time() < end
    assert work[0]["variables"]["seen"]["value"] == "by fry" and work[0]["variables"]["total"]["value"] == 12.5, work
    modeler.post(f"/engine-rest/external-task/{work[0]['id']}/complete", data={"workerId": "it's the worker", "variables": {"parcel": {"value": "a < b; 'SELECT'", "type": "String"}}}, expect=204)
    waits(ann, f"{engine}/history/process-instance/{one}", '"state":"COMPLETED"')

    product.does("looks after a process that fails")
    ann.ask("POST", f"{engine}/deployment/create", files={"deployment-name": "greeting", "greet.bpmn": ("greet.bpmn", "application/octet-stream", GREET.encode()), "greeting.groovy": ("greeting.groovy", "application/octet-stream", GREETING.encode())})
    two = ann.post(f"{engine}/process-definition/key/greet/start", data={"variables": {"shop": {"value": "Ann; it's <b>", "type": "String"}, "parts": {"value": 0, "type": "Integer"}}}).json()["id"]
    ann.get(f"{engine}/process-instance/{two}/variables", says="Good morning, Ann; it's <b>; it is 202")
    # Only when Camunda gives up does it show her the job. Until then it may be trying once more with the old number.
    job = waits(ann, f"{engine}/job?processInstanceId={two}", "Division by zero", '"retries":0', seconds=180)[0]["id"]
    ann.get(f"{engine}/job/{job}/stacktrace", headers={"Accept": "text/plain"}, says="ArithmeticException")
    ann.put(f"{engine}/process-instance/{two}/variables/parts", data={"value": 4, "type": "Integer"}, expect=204)
    ann.put(f"{engine}/job/{job}/retries", data={"retries": 1}, expect=204)
    waits(ann, f"{engine}/process-instance/{two}/variables", '"part":{"type":"Object","value":3,')

    product.does("takes things away again, and logs out")
    ann.ask("DELETE", f"{engine}/process-instance/{two}?skipCustomListeners=true", expect=204)
    ann.ask("DELETE", f"{engine}/user/fry", expect=204)
    ann.post("/camunda/api/admin/auth/user/default/logout", data={}, expect=(200, 204))
    ann.get(f"{engine}/user", expect=401)

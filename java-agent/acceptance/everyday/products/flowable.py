"""Flowable: leads the orders of a company from desk to desk, as drawn in a process."""
import json

ORDER = """<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:flowable="http://flowable.org/bpmn" targetNamespace="company">
<process id="order" name="Orders of O'Brien &amp; Sons: a &lt; b" isExecutable="true">
  <startEvent id="start"/><sequenceFlow id="f1" sourceRef="start" targetRef="sum"/>
  <scriptTask id="sum" name="Adds up" scriptFormat="groovy"><script><![CDATA[
    def total = price * count
    execution.setVariable('total', total)
    execution.setVariable('greeting', "it's ${total > 10 ? 'much' : 'little'} for ${name.toUpperCase()}".toString())
  ]]></script></scriptTask><sequenceFlow id="f2" sourceRef="sum" targetRef="half"/>
  <serviceTask id="half" flowable:expression="${total / 2}" flowable:resultVariableName="half"/><sequenceFlow id="f3" sourceRef="half" targetRef="decide"/>
  <serviceTask id="decide" flowable:type="dmn"><extensionElements><flowable:field name="decisionTableReferenceKey"><flowable:string>discount</flowable:string></flowable:field></extensionElements></serviceTask>
  <sequenceFlow id="f4" sourceRef="decide" targetRef="which"/><exclusiveGateway id="which" default="f6"/>
  <sequenceFlow id="f5" sourceRef="which" targetRef="look"><conditionExpression xsi:type="tFormalExpression"><![CDATA[${percent >= 10 && name.startsWith("O'") && total != null}]]></conditionExpression></sequenceFlow>
  <sequenceFlow id="f6" sourceRef="which" targetRef="end"/>
  <userTask id="look" name="Look at ${name}: ${greeting}" flowable:candidateGroups="sales" flowable:assignee="${boss}"/><sequenceFlow id="f7" sourceRef="look" targetRef="wait"/>
  <intermediateCatchEvent id="wait"><timerEventDefinition><timeDuration>PT1S</timeDuration></timerEventDefinition></intermediateCatchEvent><sequenceFlow id="f8" sourceRef="wait" targetRef="number"/>
  <serviceTask id="number" flowable:type="http"><extensionElements>
    <flowable:field name="requestMethod"><flowable:string>POST</flowable:string></flowable:field>
    <flowable:field name="requestUrl"><flowable:expression>http://SHOP/orders?by=number&amp;total=${total}</flowable:expression></flowable:field>
    <flowable:field name="requestHeaders"><flowable:string>Content-Type: application/json</flowable:string></flowable:field>
    <flowable:field name="requestBody"><flowable:expression><![CDATA[{"name": "${name}", "note": "${note}"}]]></flowable:expression></flowable:field></extensionElements></serviceTask>
  <sequenceFlow id="f9" sourceRef="number" targetRef="named"/>
  <serviceTask id="named" flowable:type="http"><extensionElements>
    <flowable:field name="requestMethod"><flowable:string>GET</flowable:string></flowable:field>
    <flowable:field name="requestUrl"><flowable:expression>http://${where}/orders?by=name</flowable:expression></flowable:field></extensionElements></serviceTask>
  <sequenceFlow id="f10" sourceRef="named" targetRef="mail"/>
  <serviceTask id="mail" flowable:type="mail"><extensionElements><flowable:field name="to" stringValue="ann@company.example"/><flowable:field name="from" stringValue="orders@company.example"/>
    <flowable:field name="subject" expression="Done: ${greeting}"/><flowable:field name="text" expression="${note}"/></extensionElements></serviceTask>
  <sequenceFlow id="f11" sourceRef="mail" targetRef="end"/><endEvent id="end"/>
</process></definitions>"""
DISCOUNT = """<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="https://www.omg.org/spec/DMN/20191111/MODEL/" id="discounts" name="Discounts" namespace="company"><decision id="discount" name="Discount"><decisionTable id="table" hitPolicy="FIRST">
  <input label="Total"><inputExpression id="in1" typeRef="number"><text>total</text></inputExpression></input><input label="Name"><inputExpression id="in2" typeRef="string"><text>name</text></inputExpression></input>
  <output id="out1" label="Percent" name="percent" typeRef="number"/>
  <rule><inputEntry id="a1"><text><![CDATA[> 10]]></text></inputEntry><inputEntry id="a2"><text><![CDATA[.startsWith("O'")]]></text></inputEntry><outputEntry id="o1"><text>50</text></outputEntry></rule>
  <rule><inputEntry id="b1"><text>-</text></inputEntry><inputEntry id="b2"><text>-</text></inputEntry><outputEntry id="o2"><text>0</text></outputEntry></rule>
</decisionTable></decision></definitions>"""


def use(product):
    shop = product.site("shop", {"/orders": '{"status": "ok"}'})
    mail = product.mail("mail")
    product.start("flowable/flowable-rest:8.0.0", 8080, ready="/flowable-rest/service/management/engine", status=401, env={"FLOWABLE_MAIL_SERVER_HOST": mail, "FLOWABLE_MAIL_SERVER_PORT": "25"})
    service = "/flowable-rest/service"

    product.does("lets its administrator in, who mistypes the password first, and makes an account")
    product.user("rest-admin:tset").get(f"{service}/management/engine", expect=401)
    admin = product.user("rest-admin:test")
    while admin.get("/flowable-rest/idm-api/privileges", expect=(200, 403)).status != 200:
        product.pause(1)  # It gives her the rights after it has started.
    admin.post("/flowable-rest/idm-api/users", data={"id": "fry", "firstName": "Philip J.", "lastName": "O'Brien", "email": "fry@company.example", "password": "company-1"})
    right = next(each["id"] for each in admin.get("/flowable-rest/idm-api/privileges").json()["data"] if each["name"] == "access-rest-api")
    admin.post(f"/flowable-rest/idm-api/privileges/{right}/users", data={"userId": "fry"})
    user = product.user("fry:company-1")

    product.does("learns how orders go through the company")
    drawing = ORDER.replace("SHOP", shop)
    admin.post(f"{service}/repository/deployments", files={"file": ("order.bpmn20.xml", "text/xml", drawing.encode())}, says="order")
    admin.post("/flowable-rest/dmn-api/dmn-repository/deployments", files={"file": ("discount.dmn", "text/xml", DISCOUNT.encode())}, says="discount")
    both = {"order.bpmn20.xml": drawing, "discount.dmn": DISCOUNT}
    admin.post(f"{service}/repository/deployments", files={"file": ("orders.bar", "application/zip", product.packed(both))}, says="orders")
    admin.get(f"{service}/repository/process-definitions?nameLike=%25O%27Brien+%26%25&latest=true", says='"version":2')
    app = {"key": "shop", "name": "Shop of O'Brien & Sons", "description": "It's a < b; 50% off", "theme": "theme-1", "icon": "glyphicon-asterisk", "usersAccess": None, "groupsAccess": None}
    brought = {"shop.app": json.dumps(app), **both, "docs/Tea & cups.txt": "SELECT the best tea; ../ is a folder, ${name} is not\n", "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n"}
    admin.post("/flowable-rest/app-api/app-repository/deployments", files={"file": ("shop.zip", "application/zip", product.packed(brought))}, says="shop")
    admin.get("/flowable-rest/app-api/app-repository/app-definitions?key=shop", says="Shop of O'Brien & Sons")
    admin.get(f"{service}/repository/process-definitions?key=order&latest=true", says='"version":3')

    product.does("takes an order")
    note = "It's a < b; 50% off -- ${1+1} #{x} | SELECT 1; http://localhost:8080/ ../"
    order = {"name": "O'Brien", "price": 5, "count": 3, "boss": "fry", "note": note, "where": "shop.flowable.example"}
    started = user.post(f"{service}/runtime/process-instances", data={"processDefinitionKey": "order", "businessKey": "it's 1", "variables": [{"name": name, "value": value} for name, value in order.items()]}, says="50% off").json()["id"]
    user.post(f"{service}/runtime/process-instances", data={"processDefinitionKey": "order", "variables": [{"name": name, "value": value} for name, value in {**order, "name": "Leela", "count": 1}.items()]})

    # Finding 24: Flowable's own statement holds "exists ( select 1 from", and so does the note.
    product.does("lets somebody look for the order and pass it on")
    found = user.post(f"{service}/query/tasks", data={"nameLike": "%O'Brien%", "assignee": "fry", "processInstanceVariables": [{"name": "note", "value": note, "operation": "equals", "type": "string"}]}).json()["data"]
    assert found[0]["name"] == "Look at O'Brien: it's much for O'BRIEN", found
    user.post(f"{service}/runtime/tasks/{found[0]['id']}/comments", data={"message": note, "saveProcessInstanceId": True})
    user.post(f"{service}/runtime/tasks/{found[0]['id']}", data={"action": "complete", "variables": [{"name": "answer", "value": "yes; ${name}"}]})
    product.hears("shop", "POST /orders?by=number&total=15")
    product.hears("shop", "GET /orders?by=name")
    product.hears("mail", "Subject: Done: it's much")
    past = f"{service}/history/historic-process-instances/{started}"
    # The mail goes out a moment before the process ends.
    for _ in range(20):
        if '"endActivityId":"end"' in user.get(past).text: break
        product.pause(0.5)
    user.get(past, says='"endActivityId":"end"')

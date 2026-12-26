"""Sentinel: its dashboard shows the programs of a company, and tells each how much it may take."""
import json
import time
from urllib.parse import urlencode

NODES = [{"id": "1", "parentId": None, "resource": "GET:/goods/{id}", "threadNum": 1, "passQps": 3, "blockQps": 0, "totalQps": 3, "averageRt": 7, "successQps": 3, "exceptionQps": 0, "oneMinutePass": 9, "oneMinuteBlock": 0, "oneMinuteException": 0, "oneMinuteTotal": 9}]


def use(product):
    # A program with Sentinel in it answers on a port of its own.
    shop = product.site("shop", {"/getRules": "[]", "/setRules": "success", "/getParamFlowRules": "[]", "/setParamFlowRules": "success", "/clusterNode": json.dumps(NODES), "/jsonTree": json.dumps(NODES), "/metric": "", "/": "success"})
    product.start("bladex/sentinel-dashboard:1.8.10", 8858, ready="/version")

    product.does("hears from a program inside where that is")
    tells = urlencode({"app": "shop", "app_type": 0, "hostname": "shop-1", "ip": shop, "port": 80, "v": "1.8.10", "version": int(time.time() * 1000), "pid": 1})
    product.within("shop", "wget", "-qO-", f"--post-data={tells}", f"http://{product.container}:8858/registry/machine")
    product.hears("shop", "GET /metric?")

    product.does("lets its administrator in, who mistypes the password first")
    admin = product.user()
    admin.post("/auth/login?" + urlencode({"username": "sentinel", "password": "sentinal"}), says="Invalid username or password")
    admin.get("/app/briefinfos.json", expect=401)
    admin.post("/auth/login?" + urlencode({"username": "sentinel", "password": "sentinel"}), says='"loginName":"sentinel"')

    product.does("shows what each program does")
    machine = {"ip": shop, "port": 80}
    admin.get("/app/briefinfos.json", says="shop-1")
    admin.get("/app/shop/machines.json", says=shop)
    for kind, says in (("default", '"success":true'), ("cluster", "/goods/{id}")):
        admin.get("/resource/machineResource.json?" + urlencode({**machine, "type": kind, "searchKey": ""}), says=says)
    admin.get("/metric/queryTopResourceMetric.json?" + urlencode({"app": "shop", "desc": "true", "pageIndex": 1, "pageSize": 6, "searchKey": "O'Brien; a < b"}), says='"success":true')

    product.does("tells the program its limits")
    rule = {"app": "shop", **machine, "limitApp": "default"}
    where = "?" + urlencode({"app": "shop", **machine})
    admin.get("/v1/flow/rules" + where, says='"success":true')
    flow = admin.post("/v1/flow/rule", data={**rule, "resource": "GET:/goods/{id}", "grade": 1, "count": 20, "strategy": 0, "controlBehavior": 0, "clusterMode": False}, says='"success":true').json()["data"]["id"]
    admin.put("/v1/flow/save.json?" + urlencode({"id": flow, "limitApp": "default", "resource": "GET:/goods/{id}", "grade": 1, "count": 50, "strategy": 0, "controlBehavior": 0}), says='"success":true')
    admin.get("/degrade/rules.json" + where, says='"success":true')
    admin.post("/degrade/rule", data={**rule, "resource": "SELECT name FROM tea WHERE id = ?", "grade": 0, "count": 200, "timeWindow": 10, "minRequestAmount": 5, "slowRatioThreshold": 0.5, "statIntervalMs": 1000}, says='"success":true')
    admin.post("/authority/rule", data={"app": "shop", **machine, "rule": {"resource": "com.company.Tea:find(java.lang.String)", "limitApp": "web,app; or O'Brien's", "strategy": 0}}, says='"success":true')
    admin.post("/paramFlow/rule", data={"app": "shop", **machine, "rule": {"resource": "findTea", "limitApp": "default", "grade": 1, "paramIdx": 0, "count": 5, "durationInSec": 1, "controlBehavior": 0, "paramFlowItemList": [{"object": "O'Brien & Sons", "classType": "java.lang.String", "count": 50}]}}, says='"success":true')
    admin.get("/system/new.json?" + urlencode({"app": "shop", **machine, "highestSystemLoad": 8}), says='"success":true')
    product.hears("shop", "POST /setRules")
    admin.ask("DELETE", f"/v1/flow/delete.json?id={flow}", says='"success":true')
    admin.post("/auth/logout")

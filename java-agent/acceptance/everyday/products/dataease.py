"""DataEase: people ask their databases in SQL, and make charts of the answers. The browser sends most of it in Base64."""
import base64
import json
import random
import subprocess

ORDERS = """create table orders (id int primary key, customer text, tea text, cups int, day date);
insert into orders values (1, 'O''Brien', 'green', 3, '2026-12-01'), (2, 'Ann', 'black', 5, '2026-12-02'), (3, 'Lee & Sons', 'green; mint', 8, '2026-12-03');"""
QUESTION = """-- how many cups does each customer drink? it's for the board
select customer, sum(cups) as cups, max(day) as last_day
from orders /* all of them */
where tea like '%green%' and (cups > 1 or customer in ('Ann', 'O''Brien'))
group by customer having count(*) >= 1
order by cups desc"""


def encoded(value):
    return base64.b64encode((value if isinstance(value, str) else json.dumps(value)).encode()).decode()


def openssl(*command, stdin=b""):
    return subprocess.run(["openssl", *command], input=stdin, capture_output=True, check=True).stdout


def hidden(words, key):
    """What the login page makes of a name or a password, with the key that the server tells everybody."""
    public, lock = key.split(encoded("-pk_separator-"))
    public = base64.b64decode(openssl("enc", "-d", "-aes-128-cbc", "-a", "-A", "-K", lock.encode().hex(), "-iv", (b"0" * 16).hex(), stdin=public.encode()))
    modulus = int(openssl("rsa", "-pubin", "-inform", "DER", "-modulus", "-noout", stdin=public).decode().split("=")[1], 16)
    size = (modulus.bit_length() + 7) // 8
    filled = b"\0\2" + bytes(random.randint(1, 255) for _ in range(size - len(words) - 3)) + b"\0" + words.encode()
    return base64.b64encode(pow(int.from_bytes(filled, "big"), 65537, modulus).to_bytes(size, "big")).decode()


def use(product):
    own = product.machine("own", "mysql:8.4.5", "--character-set-server=utf8mb4", env={"MYSQL_ROOT_PASSWORD": "company-1", "MYSQL_DATABASE": "dataease"})
    company = product.machine("company", "postgres:18-alpine", env={"POSTGRES_PASSWORD": "company-2", "POSTGRES_DB": "shop"})
    site = product.site("site", {"/orders": '{"data": [{"customer": "O\'Brien", "cups": 3}, {"customer": "Ann", "cups": 5}]}'})
    product.within("company", "psql", "-U", "postgres", "-d", "shop", "-c", ORDERS)
    product.within("own", "mysqladmin", "ping", "-h", "127.0.0.1", "-uroot", "-pcompany-1")
    product.start("registry.cn-qingdao.aliyuncs.com/dataease/dataease:v2.10.18", 8100, env={
        "SPRING_DATASOURCE_URL": f"jdbc:mysql://{own}:3306/dataease?autoReconnect=false&useUnicode=true&characterEncoding=UTF-8&characterSetResults=UTF-8&zeroDateTimeBehavior=convertToNull&useSSL=false&allowPublicKeyRetrieval=true",
        "SPRING_DATASOURCE_USERNAME": "root", "SPRING_DATASOURCE_PASSWORD": "company-1"})

    def asks(user, path, body=None, **more):
        """One call of the page. The answer says by a number whether it went well."""
        return user.post(f"/de2api{path}", data={} if body is None else body, says='"code":0', **more).json()["data"]

    product.does("lets its administrator in, and hears a mistyped password first")
    ann = product.user()
    while not (key := ann.get("/de2api/dekey").json()["data"]):
        product.pause(1)  # It makes this a moment after it has started.
    ann.post("/de2api/login/localLogin", data={"name": hidden("admin", key), "pwd": hidden("DataEase@12346", key)}, says='"code":')
    ann.headers["X-DE-TOKEN"] = asks(ann, "/login/localLogin", {"name": hidden("admin", key), "pwd": hidden("DataEase@123456", key)})["token"]
    asks(ann, "/datasource/tree", {"busiFlag": "datasource"})

    product.does("is told where the company's database is, by number")
    place = {"dataBase": "shop", "host": company, "port": 5432, "username": "postgres", "password": "company-2", "schema": "public", "extraParams": "", "initialPoolSize": 5, "minPoolSize": 5, "maxPoolSize": 5, "queryTimeout": 30, "urlType": "hostName", "jdbcUrl": "", "authMethod": "", "connectionType": "", "useSSH": False}
    source = {"name": "Shop of O'Brien & Sons", "description": "It's the shop; read only", "type": "pg", "pid": "0", "nodeType": "datasource", "editType": 0, "configuration": encoded(place)}
    asks(ann, "/datasource/getSchema", source)
    asks(ann, "/datasource/validate", source)
    source = asks(ann, "/datasource/save", source)
    product.pause(3)  # it opens its connections in another thread, after the answer
    tables = asks(ann, "/datasource/getTables", {"datasourceId": source["id"]})
    asks(ann, "/datasource/previewData", {"id": source["id"], "table": "orders"})

    product.does("answers questions in SQL")
    for question in (QUESTION, "select * from orders where customer = 'O''Brien'", "select count(*) from orders"):
        asks(ann, "/datasetData/previewSql", {"isCross": False, "datasourceId": source["id"], "sqlVariableDetails": "[]", "sql": encoded(question)})

    product.does("keeps a question as a data set, with a field that it calculates")
    table = random.randint(10**17, 10**18)
    asked = {"id": str(table), "name": "cups", "tableName": "cups", "type": "sql", "datasourceId": source["id"], "info": json.dumps({"table": "cups", "sql": encoded(QUESTION)}), "sqlVariableDetails": "[]", "isCross": False}
    fields = asks(ann, "/datasetData/tableField", asked)
    for number, each in enumerate(fields, 1):
        each |= {"id": str(table + number), "datasourceId": source["id"], "datasetTableId": str(table), "checked": True, "extField": 0}
    cups = next(each for each in fields if each["originName"] == "cups")
    price = {**cups, "id": str(table + 99), "name": "Price (it's 2 for each)", "extField": 2, "originName": encoded(f"ROUND([{cups['id']}] * 2.5, 2)"), "fieldShortName": None, "dataeaseName": None}
    whole = {"name": "Cups of O'Brien & Sons", "pid": "0", "nodeType": "dataset", "isCross": False, "allFields": [*fields, price],
        "union": [{"currentDs": asked, "currentDsFields": fields, "childrenDs": [], "unionToParent": {"unionType": "left", "unionFields": []}}]}
    asks(ann, "/datasetData/previewData", whole)
    kept = asks(ann, "/datasetTree/create", whole)
    asks(ann, f"/datasetTree/get/{kept['id']}")
    asks(ann, "/datasetData/getDatasetTotal", {"id": kept["id"]})

    product.does("reads a file that somebody brings")
    file = "customer,cups,remark\nO'Brien,3,it's < 5; 100%\nAnn,5,\"select a cup, or 1=1 of them\"\n".encode()
    brought = ann.post("/de2api/datasource/uploadFile", files={"file": ("O'Brien's orders.csv", "text/csv", file), "id": "0", "editType": "0"}, says='"code":0').json()["data"]
    asks(ann, "/datasource/save", {"name": "Orders on paper", "type": "Excel", "pid": "0", "nodeType": "datasource", "editType": 0, "fileName": brought["excelLabel"], "configuration": encoded(brought["sheets"]), "syncSetting": None})

    product.does("reads the company's own API")
    for number, address in enumerate((f"http://{site}/orders", "http://site.dataease.example/orders")):
        api = {"name": f"orders {number}", "deTableName": f"api_orders_{number}", "url": address, "method": "GET", "type": "table", "useJsonPath": True, "jsonPath": "$.data[*]", "apiQueryTimeout": 10, "serialNumber": number, "fields": [],
            "request": {"headers": [{"name": "Accept", "value": "application/json", "nameType": "fixed"}], "arguments": [], "rest": [], "body": {"type": "", "raw": "", "kvs": []}, "authManager": {"verification": "", "username": "", "password": ""}, "page": {"pageType": "empty", "requestData": [], "responseData": []}}}
        asks(ann, "/datasource/checkApiDatasource", {"dsType": "API", "data": encoded(api), "paramsList": encoded("[]")})

    product.does("shows a chart to its administrator, and to everybody with the link")
    known = {each["originName"]: each for each in asks(ann, f"/datasetTree/details/{kept['id']}")["allFields"]}
    chart = {"id": str(table + 500), "title": "Cups of each customer", "sceneId": "0", "tableId": kept["id"], "type": "bar", "render": "antv", "resultCount": 1000, "resultMode": "all", "dataFrom": "dataset", "isPlugin": False,
        "xAxis": [{**known["customer"], "summary": "count", "sort": "none", "filter": []}], "yAxis": [{**known["cups"], "summary": "sum", "sort": "desc", "filter": []}],
        **{axis: [] for axis in ("xAxisExt", "yAxisExt", "extStack", "extBubble", "extLabel", "extTooltip", "extColor", "drillFields", "viewFields", "flowMapStartName", "flowMapEndName")},
        "customFilter": {"logic": "or", "items": [{"type": "item", "fieldId": known["customer"]["id"], "filterType": "logic", "term": "like", "value": "O'Brien", "enumValue": [], "subTree": None}]},
        "customAttr": {}, "customStyle": {}, "senior": {}, "chartExtRequest": {"filter": [], "drill": [], "queryFrom": "panel", "resultCount": 1000, "resultMode": "all", "cache": False}}
    asks(ann, "/chartData/getData", chart)
    board = asks(ann, "/dataVisualization/saveCanvas", {"name": "Board of O'Brien & Sons", "pid": "0", "nodeType": "leaf", "type": "dashboard", "busiFlag": "dashboard", "dataState": "ready", "selfWatermarkStatus": 0, "mobileLayout": False,
        "canvasStyleData": json.dumps({"width": 1920, "height": 1080}), "componentData": json.dumps([{"id": chart["id"], "component": "UserView", "name": "Cups; it's < 9"}]), "canvasViewInfo": {chart["id"]: chart}})
    asks(ann, f"/share/switcher/{board}")
    link = ann.get(f"/de2api/share/detail/{board}", says='"code":0').json()["data"]["uuid"]
    visitor = product.user()
    opened = visitor.post("/de2api/share/proxyInfo", data={"uuid": link, "ciphertext": "", "inIframe": False, "ticket": ""}, says='"code":0')
    visitor.headers["X-DE-LINK-TOKEN"] = next(value for name, value in opened.headers.items() if name.upper() == "X-DE-LINK-TOKEN")
    asks(visitor, "/chartData/getData", {**chart, "sceneId": board})

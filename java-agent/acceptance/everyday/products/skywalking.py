"""SkyWalking: it hears from the programs of a shop what they do, and tells their people."""
import json
import time
import urllib.parse
import uuid

SHOP = "O'Brien & Sons"
WORDS = "It's 50% off; today only, a < b. Select it from C:\\Program Files\\x or ../shop for ${name} <b>now</b>"

# What the shop wants to know from the lines that its programs write.
TEA = """rules:
  - name: tea
    layer: GENERAL
    dsl: |
      filter {
        if (tag("LOG_KIND") == "TEA") {
          json { abortOnFailure false }
          extractor {
            // it's the name of who drinks: a < b
            tag who: parsed.who as String
            metrics {
              timestamp log.timestamp as Long
              labels service: log.service, service_instance_id: log.serviceInstance, kind: parsed.kind
              name "tea_cups"
              value parsed.cups as Integer
            }
          }
          sink { }
        }
      }
"""
CUPS = """expSuffix: service(['service'], Layer.GENERAL)
metricPrefix: tea
metricsRules:
  # It's all cups of the last minute; half of them are Ann's
  - name: cups
    exp: tea_cups.sum(['service', 'kind']).tagNotEqual('kind', 'none')
  - name: half_cups
    exp: (tea_cups.sum(['service']) / 2).downsampling(SUM)
"""


def use(product):
    product.machine("database", "postgres:18-alpine", env={"POSTGRES_DB": "skywalking", "POSTGRES_USER": "shop", "POSTGRES_PASSWORD": "sh0p"})
    product.within("database", "psql", "-h", "127.0.0.1", "-U", "shop", "-d", "skywalking", "-c", "select 1")
    product.start("apache/skywalking-oap-server:11.1.0-java21", 12800, ready="/graphql", status=(200, 400, 405), seconds=600, env={
        "SW_STORAGE": "postgresql", "SW_JDBC_URL": "jdbc:postgresql://database.skywalking.example:5432/skywalking", "SW_DATA_SOURCE_USER": "shop", "SW_DATA_SOURCE_PASSWORD": "sh0p",
        "SW_RECEIVER_ZIPKIN": "default", "SW_QUERY_ZIPKIN": "default"})
    ann, agent = product.user(), product.program()
    at = lambda port, path: product.base.replace(":12800", f":{port}") + path
    now = lambda: int(time.time() * 1000)

    def asks(question, **known):
        """What the page asks."""
        answer = ann.post("/graphql", data={"query": question, "variables": known}).json()
        assert not answer.get("errors"), answer["errors"]
        return answer["data"]

    def comes(found, what, seconds=150):
        """It works out its numbers once a minute."""
        end = time.time() + seconds
        while not (seen := found()):
            assert time.time() < end, f"{what} did not come"
            product.pause(3)
        return seen

    def lately():
        moment = lambda ago: time.strftime("%Y-%m-%d %H%M", time.gmtime(time.time() - 60 * ago))
        return {"start": moment(15), "end": moment(0), "step": "MINUTE"}

    product.does("hears what the programs of the shop do")
    shop, till = f"shop; {SHOP}", "till::50% on"
    whole, first, second = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
    begun = now()
    tags = lambda **values: [{"key": name.replace("_", "."), "value": value} for name, value in values.items()]
    asked = f"SELECT name, price FROM teas WHERE name = 'O''Brien' OR price < 5 -- it's all\nORDER BY 1; {WORDS}"
    agent.post("/v3/management/reportProperties", data={"service": shop, "serviceInstance": "one@10.213.0.9", "properties": [{"key": "OS Name", "value": "Linux"}, {"key": "Note", "value": WORDS}], "layer": "GENERAL"})
    agent.post("/v3/segments", data=[
        {"traceId": whole, "traceSegmentId": first, "service": shop, "serviceInstance": "one@10.213.0.9", "spans": [
            {"operationName": "SQL/PreparedStatement/execute", "startTime": begun + 5, "endTime": begun + 1705, "spanType": 1, "spanId": 1, "parentSpanId": 0, "isError": False, "spanLayer": 1, "componentId": 22, "peer": "10.213.0.77:5432",
             "tags": tags(db_type="PostgreSQL", db_instance="shop", db_statement=asked)},
            {"operationName": "/pay", "startTime": begun + 1710, "endTime": begun + 1950, "spanType": 1, "spanId": 2, "parentSpanId": 0, "isError": True, "spanLayer": 3, "componentId": 2, "peer": "till.shop.example:8080",
             "tags": tags(url="http://10.213.0.78:8080/pay?who=O'Brien&back=../shop", http_method="POST", http_status_code="500"),
             "logs": [{"time": begun + 1950, "data": [{"key": "event", "value": "error"}, {"key": "stack", "value": "java.lang.IllegalStateException: it's empty; rm the cup\n\tat shop.Till.pay(Till.java:12)"}]}]},
            {"operationName": "GET:/orders/{who}", "startTime": begun, "endTime": begun + 2000, "spanType": 0, "spanId": 0, "parentSpanId": -1, "isError": False, "spanLayer": 3, "componentId": 1, "tags": tags(url="http://shop.example/orders/O'Brien?sort=name&dir=desc", http_method="GET")}]},
        {"traceId": whole, "traceSegmentId": second, "service": till, "serviceInstance": "two", "spans": [
            {"operationName": "/pay", "startTime": begun + 1720, "endTime": begun + 1940, "spanType": 0, "spanId": 0, "parentSpanId": -1, "isError": True, "spanLayer": 3, "componentId": 1, "tags": tags(url="http://till.shop.example:8080/pay"),
             "refs": [{"refType": 0, "traceId": whole, "parentTraceSegmentId": first, "parentSpanId": 2, "parentService": shop, "parentServiceInstance": "one@10.213.0.9", "parentEndpoint": "GET:/orders/{who}", "networkAddressUsedAtPeer": "till.shop.example:8080"}]}]}])
    line = lambda text, **more: {"timestamp": now(), "service": shop, "serviceInstance": "one@10.213.0.9", "endpoint": "GET:/orders/{who}", "layer": "GENERAL", "body": {"type": "TEXT", "text": {"text": text}},
                                 "traceContext": {"traceId": whole, "traceSegmentId": first, "spanId": 0}, **more}
    agent.post("/v3/logs", data=[line(f"INFO {WORDS}"), line("ERROR java.sql.SQLException: ERROR: syntax error at or near \"'\" in SELECT * FROM teas WHERE name = 'O'Brien'")])
    agent.post("/v3/events", data=[{"uuid": str(uuid.uuid4()), "source": {"service": shop, "serviceInstance": "one@10.213.0.9", "endpoint": ""}, "name": "Restart", "type": "Normal", "message": WORDS, "parameters": {"why": "it's new; sh -c 'date'"},
                                    "startTime": begun, "endTime": begun + 900, "layer": "GENERAL"}])

    product.does("answers what its page asks")
    asks("query { version getTimeInfo { timezone currentTimestamp } }")
    services = comes(lambda: {each["name"]: each["id"] for each in asks("query($layer: String) { services: listServices(layer: $layer) { id name shortName layers } }", layer="GENERAL")["services"]}, "the programs")
    assert {shop, till} <= set(services), services
    found = comes(lambda: asks("query($service: ID!, $keyword: String) { pods: findEndpoint(serviceId: $service, keyword: $keyword, limit: 20) { id name } }", service=services[shop], keyword="orders/")["pods"], "the page")
    where = "query($asked: TraceQueryCondition) { data: queryBasicTraces(condition: $asked) { traces { segmentId endpointNames duration isError traceIds } } }"
    asked_for = {"serviceId": services[shop], "endpointId": found[0]["id"], "traceState": "ALL", "queryOrder": "BY_DURATION", "queryDuration": lately(), "minTraceDuration": 1000, "tags": [{"key": "http.method", "value": "GET"}], "paging": {"pageNum": 1, "pageSize": 20}}
    traces = comes(lambda: asks(where, asked=asked_for)["data"]["traces"], "the trace")
    assert traces[0]["traceIds"] == [whole], traces
    asks(where, asked=asked_for | {"tags": [{"key": "http.method", "value": "it's; a < b"}], "queryOrder": "BY_START_TIME"})
    spans = asks("query($id: ID!) { trace: queryTrace(traceId: $id) { spans { spanId serviceCode endpointName tags { key value } logs { data { key value } } } } }", id=whole)["trace"]["spans"]
    assert asked in json.dumps(spans, ensure_ascii=False).replace("\\n", "\n").replace("\\\\", "\\") and len(spans) == 4, spans
    logs = "query($asked: LogQueryCondition) { data: queryLogs(condition: $asked) { errorReason logs { content tags { key value } } } }"
    assert len(comes(lambda: asks(logs, asked={"serviceId": services[shop], "relatedTrace": {"traceId": whole}, "queryDuration": lately(), "paging": {"pageNum": 1, "pageSize": 15}})["data"]["logs"], "the lines")) == 2
    asks("query($asked: EventQueryCondition) { data: queryEvents(condition: $asked) { events { name message parameters { key value } } } }", asked={"source": {"service": shop}, "time": lately(), "paging": {"pageNum": 1, "pageSize": 15}})
    asks("query($during: Duration!) { data: getGlobalTopology(duration: $during, layer: \"GENERAL\") { nodes { name type isReal } calls { source target } } }", during=lately())
    measure = "query($expression: String!, $entity: Entity!, $during: Duration!) { data: execExpression(expression: $expression, entity: $entity, duration: $during) { type error results { metric { labels { key value } } values { value } } } }"
    of = {"scope": "Service", "serviceName": shop, "normal": True}
    for expression in ("avg(service_resp_time)", "service_percentile{p='50,95'}/1000 > 1", "top_n(service_instance_cpm,5,des)"):
        told = asks(measure, expression=expression, entity=of, during=lately())["data"]
        assert not told["error"], told

    product.does("keeps a page of one's own")
    page = {"name": f"Tea of {SHOP}", "layer": "GENERAL", "entity": "Service", "isRoot": False, "children": [{"x": 0, "y": 0, "w": 8, "h": 15, "i": "0", "type": "Widget", "expressions": ["avg(service_resp_time{name='it'})/1000", "service_cpm > 5"],
                                                                                                        "graph": {"type": "Line"}, "widget": {"title": "a < b; it's 50%", "tips": "<b>Select</b> it from ../list for ${name}"}}]}
    number, shelf = str(uuid.uuid4()), at(17128, "/ui-management/templates")
    assert ann.post(shelf, data={"id": number, "configuration": json.dumps(page)}).json()["status"]
    page["children"][0]["widget"]["title"] = "It's changed"
    assert ann.put(shelf, data={"id": number, "configuration": json.dumps(page)}).json()["status"]
    assert json.loads(ann.get(f"{shelf}/{number}").json()["configuration"]) == page

    product.does("takes new rules while it runs")
    for catalog, name, text in (("lal", "tea", TEA), ("log-mal-rules", "tea", CUPS)):
        ann.post(at(17128, f"/runtime/rule/addOrUpdate?catalog={catalog}&name={name}"), data=text.encode(), headers={"Content-Type": "text/plain"})
    rules = lambda: [each["catalog"] for each in ann.get(at(17128, "/runtime/rule/list")).json()["rules"] if each["name"] == "tea" and each["status"] == "ACTIVE" and each["localState"] == "RUNNING"]
    comes(lambda: len(rules()) == 2, "the rules")
    ann.post(at(17128, "/runtime/rule/addOrUpdate?catalog=lal&name=wrong"), data=TEA.replace("extractor", "extrator").encode(), headers={"Content-Type": "text/plain"}, expect=range(400, 600))
    says = lambda who, cups: line("", tags={"data": [{"key": "LOG_KIND", "value": "TEA"}]}, body={"type": "JSON", "json": {"json": json.dumps({"who": who, "kind": "Earl Grey; it's black", "cups": cups, "note": WORDS})}})

    def drinks():
        agent.post("/v3/logs", data=[says("O'Brien", 3), says("Ann", 4)])
        found = asks(measure, expression="tea_half_cups", entity=of, during=lately())["data"]
        return not found["error"] and [each for result in found["results"] for each in result["values"] if each["value"] not in (None, "0")]

    comes(drinks, "the cups")

    product.does("speaks as Prometheus, Loki and Zipkin do")
    ask = lambda port, path, **known: ann.get(at(port, path) + "?" + urllib.parse.urlencode(known)).json()
    told = ask(9090, "/api/v1/query", query='service_resp_time{service="' + shop + '", layer="GENERAL"} / 1000 > 0')
    assert told["status"] == "success", told
    ask(9090, "/api/v1/series", **{"match[]": "service_traffic{layer='GENERAL'}", "start": int(time.time()) - 900, "end": int(time.time())})
    lines = ask(3100, "/loki/api/v1/query_range", query='{service="' + shop + '"}', start=(now() - 900000) * 1000000, end=now() * 1000000, limit=50, direction="BACKWARD")
    assert "It's 50% off" in json.dumps(lines), lines
    zip_ = uuid.uuid4().hex
    agent.post(at(9411, "/api/v2/spans"), data=[{"traceId": zip_, "id": zip_[:16], "kind": "SERVER", "name": "get /tea; it's hot", "timestamp": now() * 1000, "duration": 250000, "localEndpoint": {"serviceName": "kettle", "ipv4": "10.213.0.88", "port": 80},
                                                "remoteEndpoint": {"serviceName": "o'brien"}, "tags": {"http.path": "/tea/../shop", "who": "O'Brien", "sql.query": asked, "note": WORDS}}])
    comes(lambda: "kettle" in ann.get(at(9412, "/zipkin/api/v2/services")).text, "the kettle")
    spans = comes(lambda: ask(9412, "/zipkin/api/v2/traces", serviceName="kettle", annotationQuery="who=O'Brien", lookback=900000, limit=10), "its trace")
    assert spans[0][0]["tags"]["note"] == WORDS, spans
    for catalog in ("lal", "log-mal-rules"):
        ann.post(at(17128, f"/runtime/rule/inactivate?catalog={catalog}&name=tea"))

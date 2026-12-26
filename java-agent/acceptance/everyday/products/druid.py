"""Druid: its quick start for a small machine, with the login of its handbook. Data comes in by SQL and by a task, and people ask for it."""
import json
import time
import urllib.parse

CONF = "conf/druid/single-server/nano-quickstart"
LOGIN = """
druid.extensions.loadList=["druid-basic-security", "druid-datasketches", "druid-parquet-extensions", "druid-lookups-cached-global", "postgresql-metadata-storage"]
druid.javascript.enabled=true
druid.manager.lookups.period=10000
druid.auth.authenticatorChain=["company"]
druid.auth.authenticator.company.type=basic
druid.auth.authenticator.company.initialAdminPassword=company-1
druid.auth.authenticator.company.initialInternalClientPassword=company-2
druid.auth.authenticator.company.credentialsValidator.type=metadata
druid.auth.authenticator.company.skipOnFailure=false
druid.auth.authenticator.company.authorizerName=people
druid.escalator.type=basic
druid.escalator.internalClientUsername=druid_system
druid.escalator.internalClientPassword=company-2
druid.escalator.authorizerName=people
druid.auth.authorizers=["people"]
druid.auth.authorizer.people.type=basic
"""
# What bin/start-nano-quickstart does. The image has no Perl for it. The driver of the database goes where lookups find it, too.
START = f"""cp extensions/postgresql-metadata-storage/postgresql-42.*.jar lib/ && cat >> {CONF}/_common/common.runtime.properties <<'END'{LOGIN}END
bin/run-zk conf &
for service in coordinator-overlord broker router historical middleManager; do bin/run-druid $service {CONF} & done
wait"""

ORDERS = [
    {"time": "2026-05-01T08:00:00Z", "shop": "O'Brien & Sons", "item": "Tea; green", "size": 3, "price": 2.5, "note": "a < b, 50% off; today only"},
    {"time": "2026-05-01T09:30:00Z", "shop": "Fry's", "item": "Pot", "size": 1, "price": 19.0, "note": "${name} is in ../ or C:\\Program Files\\x"},
    {"time": "2026-05-02T10:00:00Z", "shop": "O'Brien & Sons", "item": "Tea; black", "size": 9, "price": 3.0, "note": "<b>SELECT</b> the best -- it's open"},
    {"time": "2026-05-03T11:00:00Z", "shop": "Ann", "item": "Cup", "size": 2, "price": 4.5, "note": "see http://shop.druid.example/orders.json"},
]
COLUMNS = '("time" VARCHAR, "shop" VARCHAR, "item" VARCHAR, "size" BIGINT, "price" DOUBLE, "note" VARCHAR)'
LOAD = """-- Orders of O'Brien & Sons; a < b
REPLACE INTO "%s" OVERWRITE ALL
WITH "ext" AS (
  SELECT * FROM TABLE(EXTERN('{"type":"http","uris":["http://%s/orders.json"]}', '{"type":"json"}')) EXTEND """ + COLUMNS + """
)
SELECT TIME_PARSE("time") AS "__time", "shop", "item", "size", "price", "note", UPPER("item") || ' of ' || "shop" AS "title"
FROM "ext" WHERE "size" > 0 AND "item" <> 'it''s nothing'
PARTITIONED BY DAY CLUSTERED BY "shop\""""
SCRIPT = "function(x) { return x != null && x.indexOf(\"O'Brien\") === 0 && x.length > 3; }"
PLACES = """create table places (shop text primary key, city text); insert into places values ('Fry''s', 'York; north'), ('O''Brien & Sons', 'Cork'), ('Ann', 'a < b')"""


def use(product):
    lines = "".join(json.dumps(order) + "\n" for order in ORDERS)
    shop = product.machine("shop", "nginx:1.31.11-alpine-slim")
    product.within("shop", "sh", "-c", "cat > /usr/share/nginx/html/orders.json", stdin=lines.encode())
    database = product.machine("database", "postgres:18-alpine", env={"POSTGRES_PASSWORD": "company"})
    product.within("database", "psql", "-h", "127.0.0.1", "-U", "postgres", "-c", PLACES)
    product.start("apache/druid:39.0.0", 8888, "-c", START, options=("--entrypoint", "bash"), ready="/status/health")

    def ended(user, task, seconds=200):
        """Waits until a task is through."""
        task, end = urllib.parse.quote(task), time.time() + seconds
        while (now := user.get(f"/druid/indexer/v1/task/{task}/status").json()["status"])["statusCode"] == "RUNNING":
            assert time.time() < end, now
            time.sleep(1)
        assert now["statusCode"] == "SUCCESS", (now, user.get(f"/druid/indexer/v1/task/{task}/log").text[-3000:])

    def asks(user, query, *says, seconds=90, **more):
        """Asks a question in SQL. New data takes a moment."""
        end = time.time() + seconds
        while not all(word in (said := user.post("/druid/v2/sql", data={"query": query, **more}, expect=(200, 400, 500)).text) for word in says):
            assert time.time() < end, said[:2000]
            time.sleep(1)
        return said

    product.does("lets its administrator in, who mistypes the password first")
    product.user("admin:wrong").get("/status", expect=401)
    ann = product.user("admin:company-1")
    ann.get("/unified-console.html")
    ann.get("/status", says="39.0.0")
    asks(ann, "SELECT server, server_type, tier FROM sys.servers", "historical", "middle_manager")

    product.does("looks at data on a machine inside, and loads it with SQL")
    source = {"type": "http", "uris": ["http://shop.druid.example/orders.json"]}
    sample = {"type": "index", "spec": {"ioConfig": {"type": "index", "inputSource": source, "inputFormat": {"type": "json"}},
              "dataSchema": {"dataSource": "sample", "timestampSpec": {"column": "time", "format": "auto"}, "dimensionsSpec": {}}}, "samplerConfig": {"numRows": 500, "timeoutMs": 15000}}
    ann.post("/druid/indexer/v1/sampler?for=connect", data=sample, says="Tea; green")
    for name, address in (("orders", "shop.druid.example"), ("orders by number", shop)):
        ended(ann, ann.post("/druid/v2/sql/task", data={"query": LOAD % (name, address), "context": {"maxNumTasks": 2}}, expect=(200, 202)).json()["taskId"])
        asks(ann, f'SELECT COUNT(*) AS "how many" FROM "{name}"', '"how many":4')

    product.does("loads more with tasks: from the same machine, from a database inside, and from the disk")
    def task(name, source, layout, columns, time_column="time"):
        spec = {"type": "index_parallel", "spec": {
            "ioConfig": {"type": "index_parallel", "inputSource": source, "inputFormat": layout, "appendToExisting": False},
            "tuningConfig": {"type": "index_parallel", "partitionsSpec": {"type": "dynamic"}},
            "dataSchema": {"dataSource": name, "timestampSpec": {"column": time_column, "format": "auto", "missingValue": "2026-05-01"},
                           "transformSpec": {"transforms": [{"type": "expression", "name": "title", "expression": f"concat('it\\'s ', {columns[0]}, '; ', {columns[1]})"}],
                                             "filter": {"type": "not", "field": {"type": "selector", "dimension": columns[0], "value": "O'Nobody & Sons"}}},
                           "dimensionsSpec": {"dimensions": [*columns, "title"]}, "metricsSpec": [{"type": "count", "name": "count"}],
                           "granularitySpec": {"type": "uniform", "queryGranularity": "HOUR", "rollup": True, "segmentGranularity": "DAY"}}}}
        ended(ann, ann.post("/druid/indexer/v1/task", data=spec).json()["task"])
    postgres = {"connectURI": f"jdbc:postgresql://{database}:5432/postgres", "user": "postgres", "password": "company"}
    task("goods", {"type": "http", "uris": [f"http://{shop}/orders.json"]}, {"type": "json"}, ["shop", "item", "note"])
    task("places", {"type": "sql", "database": {"type": "postgresql", "connectorConfig": postgres}, "sqls": ["select shop, city from places where city <> 'O''Nowhere'"]}, {"type": "json"}, ["shop", "city"])
    task("traffic", {"type": "local", "baseDir": "quickstart/tutorial", "filter": "rollup-data.json"}, {"type": "json"}, ["srcIP", "dstIP"], "timestamp")
    asks(ann, "SELECT title, SUM(\"count\") FROM goods WHERE note LIKE '%Program Files%' GROUP BY 1", "it's Fry's; Pot")
    asks(ann, "SELECT * FROM places", "it's Fry's; York; north")
    asks(ann, "SELECT COUNT(DISTINCT srcIP) AS machines FROM traffic", '"machines":')

    product.does("asks questions in SQL, and in Druid's own language with JavaScript")
    asks(ann, """SELECT "shop", SUM("size" * "price") AS "it's worth", LATEST("note", 1024) FROM "orders" -- the best
        WHERE "shop" LIKE 'O''Br%' OR "item" IN ('Pot', 'a < b; c') GROUP BY 1 HAVING COUNT(*) >= 1 ORDER BY 2 DESC LIMIT 10""", "O'Brien & Sons", "34.5")
    asks(ann, 'SELECT "item", "note" FROM "orders" WHERE "shop" = ? AND "size" > ?', "Tea; black", parameters=[{"type": "VARCHAR", "value": "O'Brien & Sons"}, {"type": "INTEGER", "value": 3}])
    asks(ann, 'EXPLAIN PLAN FOR SELECT TIME_FLOOR("__time", \'P1D\'), APPROX_COUNT_DISTINCT_DS_HLL("shop") FROM "orders" GROUP BY 1', "PLAN")
    asks(ann, "WITH a AS (SELECT shop, item FROM orders), b AS (SELECT shop, city FROM places) SELECT a.item, b.city FROM a JOIN b ON a.shop = b.shop", "a < b", resultFormat="csv", header=True)
    asks(ann, "SELECT 'it''s a < b; -- 50% off' AS \"SELECT\", REGEXP_EXTRACT(note, '(\\w+) or') FROM orders", "50% off")
    span = {"dataSource": "orders", "granularity": "all", "intervals": ["2026-01-01/2027-01-01"]}
    cups = {"type": "longSum", "name": "cups", "fieldName": "size"}
    ask = lambda says, **query: ann.post("/druid/v2?pretty", data=span | query, says=says)
    ask("34.5", queryType="groupBy", dimensions=["shop"], filter={"type": "javascript", "dimension": "shop", "function": SCRIPT}, aggregations=[cups, {
        "type": "javascript", "name": "money", "fieldNames": ["size", "price"], "fnAggregate": "function(now, a, b) { return now + (a * b); }", "fnCombine": "function(a, b) { return a + b; }",
        "fnReset": "function() { return 0; }"}], postAggregations=[{"type": "javascript", "name": "half", "fieldNames": ["money"], "function": "function(money) { return money / 2; }"}])
    ask("O'Brien & Sons; many", queryType="scan", columns=["how", "shop"], virtualColumns=[{"type": "expression", "name": "how", "expression": "if(size > 2, concat(shop, '; many'), 'few')", "outputType": "STRING"}])
    ask("Fry", queryType="topN", dimension={"type": "extraction", "dimension": "shop", "outputName": "first", "extractionFn": {"type": "javascript", "function": "function(it) { return it.split(\"'\")[0]; }"}},
        metric="cups", threshold=5, aggregations=[cups])
    ask('"cups" : 15', queryType="timeseries", aggregations=[cups], filter={"type": "or", "fields": [{"type": "regex", "dimension": "shop", "pattern": "^(O'Brien|Fry).*"}, {"type": "like", "dimension": "item", "pattern": "%u%"}]})
    ask("Brien & Sons", queryType="search", searchDimensions=["shop"], query={"type": "insensitive_contains", "value": "o'brien &"})

    product.does("gives names to things, from a list and from the database inside")
    ann.post("/druid/coordinator/v1/lookups/config", data={}, expect=(200, 202))
    ann.post("/druid/coordinator/v1/lookups/config", expect=(200, 202), data={"__default": {
        "kinds": {"version": "v1", "lookupExtractorFactory": {"type": "map", "map": {"Pot": "O'Brien's; a < b", "Cup": "50% off ${name}"}}},
        "cities": {"version": "v1", "lookupExtractorFactory": {"type": "cachedNamespace", "extractionNamespace": {"type": "jdbc", "pollPeriod": "PT5S", "connectorConfig": {**postgres, "connectURI": "jdbc:postgresql://database.druid.example:5432/postgres"},
                   "table": "places", "keyColumn": "shop", "valueColumn": "city"}}}}})
    asks(ann, "SELECT LOOKUP(item, 'kinds') AS kind, LOOKUP(shop, 'cities') AS city FROM orders", "50% off ${name}", "York; north")

    product.does("asks with the JDBC driver of Druid")
    driver = product.program("admin:company-1")
    # The router counts on JSON without blanks, as the driver writes it.
    say = lambda what, **more: driver.post("/druid/v2/sql/avatica/", data=json.dumps({"request": what, "connectionId": "11111111-2222-4333-8444-555555555555", **more}, separators=(",", ":")).encode(),
                                           headers={"Content-Type": "application/json"}).json()
    say("openConnection", info={"user": "admin", "password": "company-1"})
    number = say("createStatement")["statementId"]
    assert "O'Brien & Sons" in json.dumps(say("prepareAndExecute", statementId=number, sql="SELECT shop, item FROM orders WHERE item LIKE 'Tea; %'", maxRowsInFirstFrame=100, maxRowCount=-1))
    say("closeStatement", statementId=number)
    say("closeConnection")

    product.does("says how long to keep the data, and takes some of it away")
    ann.post("/druid/coordinator/v1/rules/orders", data=[{"type": "loadByPeriod", "period": "P10Y", "includeFuture": True, "tieredReplicants": {"_default_tier": 1}}, {"type": "dropForever"}],
             headers={"X-Druid-Author": "Ann", "X-Druid-Comment": "It's for O'Brien & Sons; a < b"})
    ann.get("/druid/coordinator/v1/rules/orders/history?count=5", says="O'Brien")
    ann.ask("DELETE", "/druid/coordinator/v1/datasources/orders%20by%20number")
    ended(ann, ann.post("/druid/indexer/v1/task", data={"type": "kill", "dataSource": "orders by number", "interval": "2026-01-01/2027-01-01"}).json()["task"])

    product.does("lets a colleague look at the orders, and at nothing else")
    for path, body in (("authentication/db/company/users/fry", None), ("authentication/db/company/users/fry/credentials", {"password": "it's <b>; 50% off"}), ("authorization/db/people/users/fry", None),
                       ("authorization/db/people/roles/readers", None), ("authorization/db/people/users/fry/roles/readers", None),
                       ("authorization/db/people/roles/readers/permissions", [{"resource": {"name": "orders", "type": "DATASOURCE"}, "action": "READ"}])):
        ann.post(f"/proxy/coordinator/druid-ext/basic-security/{path}", data=b"" if body is None else json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    fry = product.user("fry:it's <b>; 50% off")
    end = time.time() + 90
    while "Cup" not in fry.post("/druid/v2/sql", data={"query": "SELECT item FROM orders WHERE shop = 'Ann'"}, expect=(200, 401, 403)).text:
        assert time.time() < end
        time.sleep(1)
    fry.post("/druid/v2/sql", data={"query": "SELECT * FROM goods"}, expect=400, says="'goods' not found")
    fry.post("/druid/v2/sql/task", data={"query": LOAD % ("orders", "shop.druid.example")}, expect=403)

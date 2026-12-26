"""CloudBeaver: people look at the database of the company in their browser, write SQL, and filter and change its tables."""
import hashlib
import json

GOODS = """create table goods (id serial primary key, name text, state text, size int, price numeric(10, 2), added date);
insert into goods (name, state, size, price, added) values ('O''Brien''s tea', 'open', 3, 12.50, '2026-05-01'), ('Tea pot', 'closed', 9, 20, '2026-06-01'), ('a < b', 'open', 5, 0.75, '2026-07-01'), ('50% off; today', 'open', 1, 2, '2026-08-01');
create table sold (id serial primary key, goods int references goods, cups int, made timestamp default now()); insert into sold (goods, cups) values (1, 2), (1, 3), (2, 1);
create view cheap as select name, price from goods where price < 10"""
SCRIPT = """-- What sold well: it's a list
select g.name, sum(s.cups) as cups, count(*) as times
from goods g join sold s on s.goods = g.id
where g.state in ('open', 'closed') and g.name <> '-- none; /* */'
group by g.name having sum(s.cups) > 0
order by 2 desc;

with small as (select * from goods where size < 5) select name, price * 2 as "twice the price" from small where name like '%O''Brien%' or price > 1;"""
SHARED = "g_GlobalConfiguration"
RESULTS = "statusMessage duration fullQuery results { title updateRowCount resultSet { id columns { position name label } rowsWithMetaData { data metaData } hasRowIdentifier } }"


class Browser:
    """The page of CloudBeaver, which asks everything with GraphQL and hears of long work a little later."""

    def __init__(self, product):
        self.product, self.user = product, product.user()
        self.user.get("/", says="CloudBeaver")
        self.asks("mutation openSession($defaultLocale: String) { session: openSession(defaultLocale: $defaultLocale) { valid } }", defaultLocale="en")

    def asks(self, question, fails="", **given):
        words = question.split("(")[0].split()
        said = self.user.post("/api/gql", data={"query": question, "variables": given, "operationName": words[1] if len(words) > 1 and words[1] != "{" else None}).json()
        assert bool(said.get("errors")) == bool(fails) and fails in json.dumps(said), json.dumps(said)[:1200]
        return next(iter(said["data"].values())) if said.get("data") else None

    def waits(self, task, result=""):
        """Until the work is done that an answer named."""
        for _ in range(300):
            state = self.asks("mutation getAsyncTaskInfo($id: String!) { task: asyncTaskInfo(id: $id, removeOnFinish: false) { id running status error { message } taskResult } }", id=task["id"])
            if not state["running"]:
                assert not state["error"], state
                return self.asks(f"mutation {result}($id: ID!) {{ result: {result}(taskId: $id) {{ {RESULTS} }} }}", id=task["id"]) if result else state["taskResult"]
            self.product.pause(0.1)
        raise AssertionError(f"no end of {task}")

    def login(self, name, password, fails=""):
        self.asks("query authLogin($provider: ID!, $credentials: Object) { auth: authLogin(provider: $provider, credentials: $credentials) { userTokens { userId } } }", fails=fails,
            provider="local", credentials={"user": name, "password": hashlib.md5(password.encode()).hexdigest().upper()})


class Editor:
    """A tab in which somebody works with one database."""

    def __init__(self, browser, project, connection):
        self.browser, self.at = browser, {"projectId": project, "connectionId": connection}
        self.at["contextId"] = browser.asks("mutation sqlContextCreate($projectId: ID!, $connectionId: ID!) { context: sqlContextCreate(projectId: $projectId, connectionId: $connectionId) { id } }", **self.at)["id"]

    def does(self, what, wants, returns="{ id }", **given):
        """Asks for `what`, with the names and types in `wants`."""
        names = "projectId: ID!, connectionId: ID!, contextId: ID!" + (", " + wants if wants else "")
        places = ", ".join(f"{each.split(':')[0]}: ${each.split(':')[0]}" for each in names.split(", "))
        asked = ", ".join("$" + each for each in names.split(", "))
        kind = "query" if what in ("sqlCompletionProposals", "sqlFormatQuery", "asyncSqlGroupingResultSet", "dataTransferExportDataFromResults") else "mutation"
        return self.browser.asks(f"{kind} {what}({asked}) {{ said: {what}({places}) {returns} }}", **self.at, **given)

    def runs(self, sql, says="", **filled):
        task = self.does("asyncSqlExecuteQuery", "sql: String!, resultId: ID, filter: SQLDataFilter, dataFormat: ResultDataFormat, readLogs: Boolean", sql=sql, filter={"offset": 0, "limit": 200, **filled}, dataFormat="resultset", readLogs=True)
        return self.shows(task, says)

    def shows(self, task, says=""):
        done = self.browser.waits(task, "asyncSqlExecuteResults")
        assert says in json.dumps(done, ensure_ascii=False), json.dumps(done)[:1500]
        return done["results"][0]["resultSet"] if done["results"] else None


def use(product):
    database = product.machine("database", "postgres:18-alpine", env={"POSTGRES_PASSWORD": "company"})
    product.within("database", "psql", "-h", "127.0.0.1", "-U", "postgres", "-c", GOODS)
    product.start("dbeaver/cloudbeaver:26.3.1", 8978, env={"CB_SERVER_NAME": "Company", "CB_ADMIN_NAME": "ann", "CB_ADMIN_PASSWORD": "Green-cups-1"})

    product.does("lets its administrator in, who mistypes the password first")
    ann = Browser(product)
    ann.login("ann", "Green-cups-2", fails="nvalid")
    product.pause(3)  # It wants this after a mistake.
    ann.login("ann", "Green-cups-1")

    product.does("is told where the database of the company is, by number and by name")
    connections = []
    for host in (database, "database.cloudbeaver.example"):
        config = {"name": f"Shop; O'Brien & Sons at {host}", "driverId": "postgresql:postgres-jdbc", "configurationType": "MANUAL", "host": host, "port": "5432", "databaseName": "postgres", "authModelId": "native", "saveCredentials": True,
            "credentials": {"userName": "postgres", "userPassword": "company"}, "mainPropertyValues": {"host": host, "port": "5432", "database": "postgres"}}
        given = "($projectId: ID!, $config: ConnectionConfig!)"
        ann.asks(f"mutation testConnection{given} {{ connection: testConnection(projectId: $projectId, config: $config) {{ id connectTime }} }}", projectId=SHARED, config=config)
        made = ann.asks(f"mutation createConnection{given} {{ connection: createConnection(projectId: $projectId, config: $config) {{ id }} }}", projectId=SHARED, config=config)
        ann.asks("mutation initConnection($projectId: ID!, $id: ID!) { connection: initConnection(projectId: $projectId, id: $id) { id connected } }", projectId=SHARED, id=made["id"])
        connections.append(made)

    product.does("shows what is in the database")
    path = f"node://{SHARED}/datasources/{connections[0]['id']}"
    children = "query navNodeChildren($parentPath: ID!) { children: navNodeChildren(parentPath: $parentPath) { uri name nodeType hasChildren } }"
    for name in ("Databases", "postgres", "Schemas", "public", "Tables", "goods"):
        found = {each["name"]: each["uri"] for each in ann.asks(children, parentPath=path)}
        assert name in found, (name, found)
        path = found[name]
    goods = path
    assert "price" in json.dumps(ann.asks(children, parentPath={each["name"]: each["uri"] for each in ann.asks(children, parentPath=goods)}["Columns"]))
    said = ann.asks("query metadataGetNodeDDL($nodeId: ID!) { ddl: metadataGetNodeDDL(nodeId: $nodeId) }", nodeId=goods)
    assert "CREATE TABLE" in said, said

    # Two connections to the same database: what she does in one is asked anew in the other.
    for made in connections:
        product.does(f"runs what she writes in SQL ({'by number' if made is connections[0] else 'by name'})")
        editor = Editor(ann, SHARED, made["id"])
        editor.runs("select * from goods", says="50% off; today")
        script = ann.asks("query sqlParseScript($projectId: ID!, $id: ID!, $script: String!) { script: sqlParseScript(projectId: $projectId, connectionId: $id, script: $script) { queries { start end } } }",
            projectId=SHARED, id=made["id"], script=SCRIPT)["queries"]
        assert len(script) == 2, script
        for each, says in zip(script, ("O'Brien's tea", "25")):
            shown = editor.runs(SCRIPT[each["start"]:each["end"]], says=says)
        count = editor.does("asyncSqlRowDataCount", "resultsId: ID!", resultsId=shown["id"])
        ann.waits(count)
        assert ann.asks("mutation asyncSqlRowDataCountResult($taskId: ID!) { count: asyncSqlRowDataCountResult(taskId: $taskId) }", taskId=count["id"]) == 2
        # Her statement stands behind "explain (format xml)".
        plan = editor.does("asyncSqlExplainExecutionPlan", "query: String!, configuration: Object!", query="select name from goods where price > 1 or name = 'it''s; a < b'", configuration={})
        ann.waits(plan)
        assert "Seq Scan" in json.dumps(ann.asks("mutation asyncSqlExplainExecutionPlanResult($taskId: ID!) { plan: asyncSqlExplainExecutionPlanResult(taskId: $taskId) { nodes { type name condition } } }", taskId=plan["id"]))
        editor.runs("update goods set state = 'open' where name like 'Tea%' and price between 1 and 100")
        editor.does("sqlCompletionProposals", "query: String!, position: Int!, maxResults: Int", "{ replacementString type }", query="select * from goo", position=17, maxResults=20)
        said = editor.does("sqlFormatQuery", "query: String!", "", query="select a,b from goods where a='x; y' or b is null")
        assert "goods" in said, said

        # The box above a table also takes a condition such as "price > 3". That is half a statement, which the agent refuses, so nobody types one here (docs/detection.md, "Known limitations").
        product.does(f"filters, sorts and groups a table ({'by number' if made is connections[0] else 'by name'})")
        opened = goods.replace(connections[0]["id"], made["id"])
        def reads(says, **filled):
            task = editor.does("asyncReadDataFromContainer", "containerNodePath: ID!, resultId: ID, filter: SQLDataFilter, dataFormat: ResultDataFormat", containerNodePath=opened, filter={"offset": 0, "limit": 200, **filled}, dataFormat="resultset")
            return editor.shows(task, says)
        reads("Tea pot")
        reads("O'Brien's tea", constraints=[{"attributeName": "name", "operator": "LIKE", "value": "%O'Brien%"}, {"attributeName": "price", "orderPosition": 0, "orderAsc": False}])
        reads("O'Brien's tea", constraints=[{"attributeName": "price", "operator": ">", "value": 3}, {"attributeName": "state", "operator": "=", "value": "open"}], orderBy="price desc, name")

        product.does(f"changes a table by hand ({'by number' if made is connections[0] else 'by name'})")
        shown = reads("a < b", constraints=[{"attributeName": "id", "orderPosition": 0, "orderAsc": True}])
        names = [column["label"] for column in shown["columns"]]
        assert "name" in names, shown["columns"]
        rows = {row["data"][names.index("name")]: row for row in shown["rowsWithMetaData"]}
        change = {"data": rows["Tea pot"]["data"], "metaData": rows["Tea pot"]["metaData"], "updateValues": {str(names.index("name")): "Tea pot; it's new -- or not", str(names.index("price")): "21.50"}}
        added = {"data": [None, "O'Brien & Sons (2)", "open", 7, "3.25", "2026-12-26"], "metaData": {}}
        wants = "resultsId: ID!, updatedRows: [SQLResultRow!], deletedRows: [SQLResultRow!], addedRows: [SQLResultRow!]"
        said = editor.does("updateResultsDataBatchScript", wants, "", resultsId=shown["id"], updatedRows=[change], deletedRows=[], addedRows=[added])
        assert "UPDATE" in said and "INSERT" in said, said
        ann.waits(editor.does("asyncUpdateResultsDataBatch", wants, resultsId=shown["id"], updatedRows=[change], deletedRows=[], addedRows=[added]))
        shown = reads("it's new -- or not", constraints=[{"attributeName": "id", "orderPosition": 0, "orderAsc": True}])
        rows = {row["data"][names.index("name")]: row for row in shown["rowsWithMetaData"]}
        back = {**{key: rows["Tea pot; it's new -- or not"][key] for key in ("data", "metaData")}, "updateValues": {str(names.index("name")): "Tea pot"}}
        gone = {key: rows["O'Brien & Sons (2)"][key] for key in ("data", "metaData")}
        ann.waits(editor.does("asyncUpdateResultsDataBatch", wants, resultsId=shown["id"], updatedRows=[back], deletedRows=[gone], addedRows=[]))
        assert "it's new" not in json.dumps(reads("Tea pot"))
        task = editor.does("asyncSqlGroupingResultSet", "originalResultsId: ID!, columnNames: [String!], functions: [String!], showDuplicatesOnly: Boolean, filter: SQLDataFilter, dataFormat: ResultDataFormat",
            originalResultsId=shown["id"], columnNames=["state"], functions=["COUNT(*)", "SUM(price)"], showDuplicatesOnly=False, filter={"offset": 0, "limit": 200}, dataFormat="resultset")
        editor.shows(task, "open")

    product.does("gives a table out as a file")
    shown = editor.runs("select name, price, 'a; \"b\", c' as more from goods order by id", says="50% off; today")
    task = editor.does("dataTransferExportDataFromResults", "resultsId: ID!, parameters: DataTransferParameters!", resultsId=shown["id"], parameters={
        "processorId": "stream_consumer:stream.csv", "processorProperties": {"delimiter": ";", "header": "top"}, "outputSettings": {"encoding": "UTF-8", "insertBom": False, "fileName": "What we sell; 2026"}})
    ann.user.get(f"/api/data/{ann.waits(task)}", says="50% off; today")

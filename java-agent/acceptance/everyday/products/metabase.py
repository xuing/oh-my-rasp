"""Metabase: an administrator sets it up, asks the database of the company, and lets others ask."""
import json
from urllib.parse import quote

TABLE = """create table goods (id serial primary key, name text, state text, size int, added date);
insert into goods (name, state, size, added) values ('O''Brien''s tea', 'open', 3, '2026-05-01'), ('Tea pot', 'closed', 9, '2026-06-01'), ('a < b', 'open', 5, '2026-07-01')"""
# Whoever answers fills in the places. What stands in square brackets counts only when somebody does.
QUESTION = """-- What we sell: it's a < b
select name, size * 2 as twice from goods
where {{state}} and size < {{most}} [[and name like {{name}}]] [[and added > {{since}}]]
order by 2 desc"""
PLACES = {"state": ("dimension", "string/="), "most": ("number", "number/="), "name": ("text", "category"), "since": ("date", "date/single")}

SOLD = '''Customer,Cups (sold),"Price, in EUR",It's new?,select,Order by; date
O'Brien & Sons,3,12.50,true,a < b,2026-05-01
"50% off; today only, ""all""",9,2.00,false,-- none,2026-06-01
"where 1 = 1 or (size > 2)",5,0.75,true,/* tea */,2026-07-01
'''


def number(place):
    """The page gives each place one."""
    return f"0e5c1f00-0000-4000-8000-{list(PLACES).index(place):012}"


def given(**values):
    """What somebody filled in, as the page sends it."""
    return [{"id": number(name), "type": PLACES[name][1], "value": value, "target": ["dimension" if name == "state" else "variable", ["template-tag", name]]} for name, value in values.items()]


def use(product):
    database = product.machine("database", "postgres:18-alpine", env={"POSTGRES_PASSWORD": "company"})
    product.within("database", "psql", "-h", "127.0.0.1", "-U", "postgres", "-c", TABLE)
    product.start("metabase/metabase:v0.66.3.3", 3000, ready="/api/health")
    admin = product.user()

    product.does("is set up")
    token = admin.get("/api/session/properties").json()["setup-token"]
    admin.post("/api/setup", data={
        "token": token, "prefs": {"site_name": "Company", "site_locale": "en", "allow_tracking": False}, "database": None,
        "user": {"first_name": "Ann", "last_name": "Lee", "email": "ann@example.com", "password": "Winter-2026-ann", "site_name": "Company"}})

    product.does("lets its administrator in")
    admin = product.user()
    admin.post("/api/session", data={"username": "ann@example.com", "password": "Winter-2026-ann"})

    product.does("is told about the database of the company")
    company = admin.post("/api/database", data={
        "engine": "postgres", "name": "Company", "is_full_sync": True, "auto_run_queries": True,
        "details": {"host": database, "port": 5432, "dbname": "postgres", "user": "postgres", "password": "company", "ssl": False}}).json()["id"]

    product.does("answers a question that somebody wrote in SQL")
    # The product puts a comment in front of the query.
    admin.post("/api/dataset", says="completed", data={
        "database": company, "type": "native", "native": {"query": "select datname, pg_database_size(datname) as size from pg_database where datname like '%post%' order by 2 desc"}})

    product.does("keeps the question on a dashboard")
    card = admin.post("/api/card", data={
        "name": "Databases", "display": "table", "visualization_settings": {},
        "dataset_query": {"database": company, "type": "native", "native": {"query": "select count(*) from pg_stat_activity"}}}).json()["id"]
    admin.post(f"/api/card/{card}/query", says="completed", data={})
    # Afterwards the product's own statements must not be taken for this one.
    tag = {"id": "0e5c1f00-0000-4000-8000-000000000008", "name": f"#{card}-databases", "display-name": f"#{card} Databases", "type": "card", "card-id": card}
    admin.post("/api/dataset", says="completed", data={"database": company, "type": "native", "native": {"query": f"select * from {{{{#{card}-databases}}}} as counted where 1 < 2", "template-tags": {tag["name"]: tag}}})
    admin.post("/api/dashboard", data={"name": "Daily"})
    # Finding 71: refused as an attack on Pentaho.
    admin.get("/api/search?q=require.js", says='"total":0')

    product.does("answers questions that leave places open")
    fields = {}
    while not fields:
        product.pause(1)  # It looks at the tables in the background.
        for table in admin.get(f"/api/database/{company}/metadata").json()["tables"]:
            if table["name"] == "goods":
                goods, fields = table["id"], {each["name"]: each["id"] for each in table["fields"]}
    tags = {name: {"id": number(name), "name": name, "display-name": name.title(), "type": kind} for name, (kind, _) in PLACES.items()}
    tags["state"] |= {"dimension": ["field", fields["state"], None], "widget-type": "string/="}
    asked = {"database": company, "type": "native", "native": {"query": product.typed(QUESTION), "template-tags": tags}}
    for filled, says in ((given(most="100"), "Tea pot"), (given(state=["open"], most="10", name="%O'Brien%"), "O'Brien's tea"), (given(state=["open", "closed"], most="6", since="2026-06-15"), "a < b")):
        assert says in json.dumps(admin.post("/api/dataset", data={**asked, "parameters": filled}, says="completed").json()["data"]["rows"]), filled
    # She keeps a piece of a question under a name, and puts it into others. In a statement that looks like an injection.
    piece = admin.post("/api/native-query-snippet", data={"name": "small ones", "description": "It's < 5", "content": "state = 'open' and size < 5"}).json()["id"]
    tag = {"id": "0e5c1f00-0000-4000-8000-000000000009", "name": "snippet: small ones", "display-name": "Snippet: small ones", "type": "snippet", "snippet-name": "small ones", "snippet-id": piece}

    def with_piece(question, **places):
        return {"database": company, "type": "native", "native": {"query": question, "template-tags": {tag["name"]: tag, **places}}}
    robot = product.program(X_API_Key=admin.post("/api/api-key", data={"name": "Robot", "group_id": 2}).json()["unmasked_key"])
    for somebody in (admin, robot):
        somebody.post("/api/dataset", says="O'Brien's tea", data=with_piece("select name from goods where {{snippet: small ones}} order by name"))
    chosen = ["and", ["contains", ["field", fields["name"], None], "O'Brien"], ["<", ["field", fields["size"], None], 10], ["!=", ["field", fields["state"], None], "closed; it's -- gone"]]
    admin.post("/api/dataset", says='"rows":[["open",1]]', data={"database": company, "type": "query", "query": {"source-table": goods, "filter": chosen, "aggregation": [["count"]], "breakout": [["field", fields["state"], None]]}})

    product.does("shows a question to everybody, who fill in the places")
    admin.put("/api/setting/enable-public-sharing", data={"value": True})

    def shared(name, question):
        card = admin.post("/api/card", data={"name": name, "display": "table", "visualization_settings": {}, "dataset_query": question}).json()["id"]
        return card, admin.post(f"/api/card/{card}/public_link", data={}).json()["uuid"]
    card, shown = shared("Goods", asked)
    admin.post(f"/api/card/{card}/query", data={"parameters": given(most="4")}, says="O'Brien's tea")
    _, small = shared("Small ones", with_piece("select name from goods where {{snippet: small ones}} [[and name like {{name}}]] order by name", name=tags["name"]))
    guest = product.user()
    for filled, says in ((given(most="100"), "Tea pot"), (given(most="100", name="%O'Brien%"), "O'Brien's tea"), (given(most="100", state=["open"], name="a < b"), "a < b"), (given(most="100", name="' or 1 = 1 --"), '"rows":[]')):
        guest.get(f"/api/public/card/{shown}/query?parameters=" + quote(json.dumps(filled)), says=says)
    # Nobody has looked for a name in this one yet, and it holds a piece that somebody saved before.
    guest.get(f"/api/public/card/{small}/query?parameters=" + quote(json.dumps(given(name="%O'Brien%"))), says="O'Brien's tea")
    guest.get("/api/card", expect=401)

    # Nothing stands behind the piece here.
    product.does("answers a question that ends with a piece of another one")
    admin.post("/api/dataset", says="O'Brien's tea", data=with_piece("select name from goods where {{snippet: small ones}}"))

    # Its columns get names that she wrote into a table on her desk. One is called like two words of SQL, which Metabase's own statements have as well.
    product.does("gets a table that somebody has as a file, and gives one out")
    admin.put("/api/setting/uploads-settings", data={"value": {"db_id": company, "schema_name": "public", "table_prefix": "brought_"}}, expect=204)
    model = admin.post("/api/upload/csv", files={"file": ("What's sold (2026); all.csv", "text/csv", SOLD.encode()), "collection_id": "root"}).text
    assert "O'Brien & Sons" in json.dumps(admin.post(f"/api/card/{model}/query", data={}, says="completed").json()["data"]["rows"]), model
    brought = admin.get(f"/api/card/{model}").json()["table_id"]
    admin.post(f"/api/table/{brought}/append-csv", files={"file": ("more.csv", "text/csv", SOLD.replace("O'Brien & Sons", "Tea (green); new").encode())})
    assert "Tea (green); new" in json.dumps(admin.post(f"/api/card/{model}/query", data={}, says="completed").json()["data"]["rows"]), model
    admin.post("/api/dataset", data={"database": company, "type": "query", "query": {"source-table": brought, "filter": ["contains", ["field", "customer", {"base-type": "type/Text"}], "O'Brien"], "aggregation": [["count"]]}}, says="completed")
    assert "O'Brien & Sons" in admin.ask("POST", f"/api/card/{model}/query/csv", form={"parameters": "[]"}).text

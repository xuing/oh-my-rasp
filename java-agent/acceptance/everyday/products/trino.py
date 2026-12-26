"""Trino: people ask in SQL for what lies in a database inside, in memory and in its examples. It has no login as it comes."""
import time
import urllib.parse

TABLE = """create table orders (id serial primary key, shop text, item text, size int, price numeric(8,2), added timestamp);
insert into orders (shop, item, size, price, added) values ('O''Brien & Sons', 'Tea; green', 3, 2.50, '2026-05-01'), ('Fry''s', 'Pot', 1, 19, '2026-05-02'), ('Ann', 'a < b', 2, 4.5, '2026-05-03')"""
# What people write into etc/trino/catalog. A password stands in the environment.
CATALOG = """cat > /etc/trino/catalog/shop.properties <<'END'
connector.name=postgresql
connection-url=jdbc:postgresql://database.trino.example:5432/postgres
connection-user=postgres
connection-password=${ENV:SHOP_PASSWORD}
END
exec /usr/lib/trino/bin/launcher run --etc-dir /etc/trino"""
TWICE = """WITH FUNCTION twice(x integer) RETURNS integer LANGUAGE PYTHON WITH (handler = 'twice') AS $$
def twice(x):
    # it's a < b; 50% off
    return x * 2
$$
SELECT twice(21) AS "SELECT", 'it''s' AS word"""


def use(product):
    database = product.machine("database", "postgres:18-alpine", env={"POSTGRES_PASSWORD": "company"})
    product.within("database", "psql", "-h", "127.0.0.1", "-U", "postgres", "-c", TABLE)
    product.start("trinodb/trino:484", 8080, "sh", "-c", CATALOG, ready="/v1/info", options=("--memory", "4g"), env={"CATALOG_MANAGEMENT": "dynamic", "SHOP_PASSWORD": "company"})
    product.within("", "/usr/lib/trino/bin/health-check")

    def asks(who, query, *says, fails="", **headers):
        """Asks as Trino's own client does: it sends a statement and follows the addresses in the answers until there is none."""
        user = product.program(**{"X-Trino-User": who, "X-Trino-Source": "trino-cli", "X-Trino-Time-Zone": "Asia/Tokyo", "X-Trino-Client-Tags": "tea,a < b", **headers})
        now = user.post("/v1/statement", data=query.encode(), headers={"Content-Type": "text/plain"}).json()
        rows, end = [], time.time() + 120
        while True:
            rows += now.get("data") or []
            if "nextUri" not in now:
                break
            assert time.time() < end, now
            now = user.get(urllib.parse.urlsplit(now["nextUri"]).path).json()
        error = (now.get("error") or {}).get("message", "")
        said = str(rows) + error + str(now.get("updateType"))
        assert fails in error if fails else not error, (query, error)
        assert all(word in said for word in says), (query, said[:2000])
        return now["id"]

    product.does("opens the web page and looks at what goes on")
    ann = product.user()
    ann.get("/ui/")
    ann.get("/ui/api/stats", expect=401)
    ann.post("/ui/auth/login", data={"username": "Ann O'Brien", "password": ""})
    ann.get("/ui/auth/info", says="Ann O'Brien")
    ann.get("/ui/api/stats", says="runningQueries")

    product.does("asks the examples, and works out things")
    asks("ann", "SHOW CATALOGS", "shop", "tpch")
    asks("ann", "SHOW TABLES FROM tpch.tiny LIKE '%ation'", "nation")
    asks("ann", """SELECT n.name, count(*) AS "how many", sum(o.totalprice) FROM tpch.tiny.orders o JOIN tpch.tiny.customer c ON o.custkey = c.custkey -- it's the best
        JOIN tpch.tiny.nation n ON c.nationkey = n.nationkey WHERE n.name IN ('JAPAN', 'O''Brien') OR regexp_like(n.name, '^F.*(CE|x); ?$|FRANCE') GROUP BY 1 HAVING count(*) > 1 ORDER BY 2 DESC LIMIT 10""", "JAPAN", "FRANCE")
    asks("ann", """SELECT transform(ARRAY['a < b', '50% off; today'], x -> upper(x) || ' ../'), json_extract_scalar('{"it''s": ["<b>x</b>"]}', '$["it''s"][0]'), 'C:\\Program Files\\x ${name}', format('%s & %05d', 'Sons', 9)""", "50% OFF; TODAY ../", "<b>x</b>", "00009")
    asks("ann", "EXPLAIN ANALYZE SELECT count(*) FROM tpch.tiny.lineitem WHERE comment LIKE '%it''s%'", "Trino version")
    asks("ann", "SELECT it is wrong; FROM", fails="mismatched input")

    product.does("keeps a table in memory, and looks into the database inside")
    asks("ann", "CREATE TABLE memory.default.notes (name varchar, words varchar, added timestamp)")
    asks("ann", "INSERT INTO memory.default.notes VALUES ('Fry''s', 'SELECT the best -- it''s <b>open</b>; ''50% off''', now()), ('Ann', '../ and ${name}', now())")
    asks("ann", "SELECT o.item, n.words FROM shop.public.orders o JOIN memory.default.notes n ON o.shop = n.name WHERE o.price > 10 OR o.shop = 'O''Brien & Sons'", "Pot", "50% off")
    asks("ann", "SELECT shop, sum(size * price) FROM shop.public.orders WHERE item LIKE 'Tea; %' AND added > date '2026-04-30' GROUP BY shop", "O'Brien & Sons", "7.50")
    asks("ann", "INSERT INTO shop.public.orders (shop, item, size, price) SELECT name, 'it''s; new', 5, 1.5 FROM memory.default.notes WHERE name = 'Ann'")
    asks("ann", "CREATE TABLE shop.public.best AS SELECT shop, max(price) AS \"most; of all\" FROM shop.public.orders GROUP BY shop")
    asks("ann", "SELECT * FROM TABLE(shop.system.query(query => 'select shop, string_agg(item, '' & '' order by id) as items from orders where size > 1 group by shop'))", "a < b & it's; new")
    asks("ann", "CALL shop.system.execute(query => 'create index orders_by_shop on orders (shop)')")
    asks("ann", "UPDATE shop.public.orders SET size = 6 WHERE shop = 'Ann' AND item = 'it''s; new'")
    asks("ann", "SHOW CREATE TABLE shop.public.best", "most; of all")

    product.does("prepares a question, and asks it again and again")
    question = "SELECT item, size FROM shop.public.orders WHERE shop = ? AND size > ?"
    asks("ann", f"PREPARE by_shop FROM {question}")
    for shop, says in (("O''Brien & Sons", "Tea; green"), ("Ann", "a < b")):
        asks("ann", f"EXECUTE by_shop USING '{shop}', 1", says, **{"X-Trino-Prepared-Statement": "by_shop=" + urllib.parse.quote_plus(question)})
    asks("ann", "EXECUTE IMMEDIATE 'SELECT price FROM shop.public.orders WHERE shop = ?' USING 'Fry''s'", "19.00")

    product.does("writes functions of his own")
    asks("ann", "WITH FUNCTION hello(name varchar) RETURNS varchar BEGIN DECLARE said varchar DEFAULT 'it''s '; IF name <> '' THEN SET said = said || name || '; hello'; END IF; RETURN said; END SELECT hello(shop) FROM shop.public.orders", "it's Fry's; hello")
    asks("ann", TWICE, "42")

    product.does("adds another database by its name and by its number")
    for name, address in (("copy", "database.trino.example"), ("number", database)):
        asks("ann", f"""CREATE CATALOG {name} USING postgresql WITH ("connection-url" = 'jdbc:postgresql://{address}:5432/postgres', "connection-user" = 'postgres', "connection-password" = 'company')""")
        asks("ann", f"SELECT count(*) FROM {name}.public.orders", "[[4]]")
        asks("ann", f"DROP CATALOG {name}")

    product.does("stops a question that takes too long, and logs out")
    fry = product.program(**{"X-Trino-User": "fry"})
    long = fry.post("/v1/statement", data=b"SELECT count(*) FROM tpch.sf1000.lineitem a, tpch.sf1000.lineitem b WHERE a.comment < b.comment").json()
    fry.get(urllib.parse.urlsplit(long["nextUri"]).path)
    ann.get("/ui/api/query", says="sf1000")
    asks("ann", f"CALL system.runtime.kill_query(query_id => '{long['id']}', message => 'it''s too long; sorry')")
    asks("ann", "SELECT query, error_code FROM system.runtime.queries WHERE \"user\" = 'fry'", "ADMINISTRATIVELY_KILLED")
    ann.get(f"/ui/api/query/{long['id']}", says="too long")
    ann.get("/ui/auth/logout")

"""Neo4j: people write Cypher, load tables from a machine of the company and ask procedures, over HTTP and over Bolt."""
import os
import socket
import struct

IMAGE = "neo4j:5.26.35-community"
GOODS = "name,size,state\\nTea pot,9,open\\nO'Brien's tea,3,open\\na < b; 50% off,7,sold\\n"


def packed(value):
    """A text, a number or a map as Bolt writes it."""
    if isinstance(value, str):
        text = value.encode()
        return (bytes([0x80 | len(text)]) if len(text) < 16 else b"\xd1" + struct.pack(">H", len(text))) + text
    if isinstance(value, int):
        return b"\xca" + struct.pack(">i", value)
    return bytes([0xA0 | len(value)]) + b"".join(packed(name) + packed(each) for name, each in value.items())


class Page:
    """Neo4j's own page in the browser. It speaks Bolt with the server, through a WebSocket."""

    def __init__(self, product, name, password):
        host = product.base.split("//")[1].split(":")[0]
        self.line = socket.create_connection((host, 7687), timeout=60)
        self.line.sendall(f"GET / HTTP/1.1\r\nHost: {host}:7687\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nOrigin: {product.base}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: c2l4dGVlbiBieXRlcyE=\r\n\r\n".encode())
        self.read, self.heard = self.line.makefile("rb"), b""
        while self.read.readline().strip():
            pass
        self.send(bytes.fromhex("6060b017" "00000405") + bytes(12))
        assert self.take(4) == b"\0\0\4\5"
        self.send(self.message(0x01, {"user_agent": "neo4j-browser/v5.26.0", "bolt_agent": {"product": "neo4j-javascript/5.26.0"}}))
        self.answer()
        self.send(self.message(0x6A, {"scheme": "basic", "principal": name, "credentials": password}))
        self.answer()

    @staticmethod
    def message(kind, *values):
        said = bytes([0xB0 | len(values), kind]) + b"".join(map(packed, values))
        return struct.pack(">H", len(said)) + said + b"\0\0"

    def send(self, content):
        key = os.urandom(4)
        size = bytes([0x80 | len(content)]) if len(content) < 126 else b"\xfe" + struct.pack(">H", len(content))
        self.line.sendall(b"\x82" + size + key + bytes(each ^ key[i % 4] for i, each in enumerate(content)))

    def take(self, count):
        while len(self.heard) < count:
            size = self.read.read(2)[1]
            self.heard += self.read.read(size if size < 126 else int.from_bytes(self.read.read(2 if size == 126 else 8), "big"))
        taken, self.heard = self.heard[:count], self.heard[count:]
        return taken

    def answer(self):
        """All that comes until the server says that it is done."""
        said = b""
        while True:
            message = b""
            while size := int.from_bytes(self.take(2), "big"):
                message += self.take(size)
            said += message
            if message and message[1] != 0x71:
                assert message[1] == 0x70, message[:400]
                return said

    def asks(self, text, says, **values):
        self.send(self.message(0x10, text, values, {"db": "neo4j"}) + self.message(0x3F, {"n": -1}))
        said = self.answer() + self.answer()
        assert says.encode() in said, said[:400]


def use(product):
    files = product.site("files", {"/goods.csv": GOODS, "/colours.csv": "name,colour\\nTea pot,green\\n", "/prices.csv": "name,price\\nTea pot,12\\nO'Brien's tea,4\\n", "/goods.json": '[{"name": "Cup", "size": 2}, {"name": "O\'Brien", "size": 4}]'})
    product.start(IMAGE, 7474, ready="/", java="JDK_JAVA_OPTIONS", seconds=180, env={"NEO4J_AUTH": "neo4j/green-cups-1", "NEO4J_PLUGINS": '["apoc"]', "NEO4J_server_memory_heap_max__size": "1g"})

    def asks(user, text, base="neo4j", expect=range(200, 300), says='"errors":[]', **values):
        return user.post(f"/db/{base}/tx/commit", data={"statements": [{"statement": text, "parameters": values, "resultDataContents": ["row", "graph"]}]}, headers={"Accept": "application/json"}, expect=expect, says=says)

    product.does("lets its administrator in, who mistypes the password first")
    asks(product.user("neo4j:green-cups-2"), "RETURN 1", expect=401, says="Unauthorized")
    ann = product.user("neo4j:green-cups-1")
    asks(ann, "SHOW CURRENT USER YIELD user RETURN user", says='"neo4j"')

    product.does("learns what the shop sells")
    asks(ann, "CREATE CONSTRAINT goods_name IF NOT EXISTS FOR (g:Goods) REQUIRE g.name IS UNIQUE")
    asks(ann, "CREATE FULLTEXT INDEX goods_text IF NOT EXISTS FOR (g:Goods) ON EACH [g.name, g.text]")
    asks(ann, "UNWIND $goods AS each MERGE (g:Goods {name: each.name}) SET g += each RETURN count(g)", says='"row":[3]', goods=[
        {"name": "O'Brien & Sons: a < b", "text": "50% off; today only. MATCH the best <b>tea</b> or C:\\Program Files\\x // no comment"},
        {"name": "MATCH (n) RETURN n", "text": "../ is a folder, ${name} and {{name}} are not"}, {"name": "x' OR 1 = 1 //", "text": "CALL me"}])
    # Somebody writes everything into the text, as in the editor of the browser.
    asks(ann, """// What we sell: it's a < b
MERGE (s:Shop {name: "O'Brien & Sons", url: 'http://shop.example/a?b=c&d=1;2'})
WITH s MATCH (g:Goods) WHERE g.name CONTAINS 'O\\'Brien' OR g.name =~ '(?i)match .*' // or both
MERGE (s)-[r:SELLS {since: date('2026-12-26')}]->(g) ON CREATE SET r.price = 3 * 2 - 1
RETURN s.name, collect(g.name)[0..5], [x IN range(1, 3) WHERE x <> 2 | x * x] /* and squares */""", says="[1,9]")

    # Before anybody names that machine over HTTP: whoever has done so would answer for these.
    product.does("shows its own page, where somebody writes the same")
    page = Page(product, "neo4j", "green-cups-1")
    page.asks(f"LOAD CSV WITH HEADERS FROM 'http://{files}/colours.csv' AS line RETURN line.colour", says="green")
    page.asks("LOAD CSV WITH HEADERS FROM $from AS line MERGE (g:Goods {name: line.name}) SET g.colour = line.colour RETURN g.colour", says="green", **{"from": f"http://{files}/colours.csv"})
    page.asks("MATCH (g:Goods) WHERE g.name CONTAINS \"O'Brien\" OR g.name = $name RETURN g.name // it's a < b", says="Sons", name="x' OR 1 = 1 //")

    product.does("talks to the command line on somebody's own machine")
    product.machine("home", IMAGE, "sleep", "infinity", options=("--network", "ohmyrasp-everyday-outside", "--entrypoint", ""))
    server = "bolt://" + product.base.split("//")[1].split(":")[0] + ":7687"
    for text, says in ((f"LOAD CSV WITH HEADERS FROM 'http://{files}/prices.csv' AS line RETURN count(line);", "2"),
                       ("LOAD CSV WITH HEADERS FROM 'http://files.neo4j.example/prices.csv' AS line MERGE (g:Goods {name: line.name}) SET g.price = toInteger(line.price) RETURN sum(g.price);", "16"),
                       ("MATCH (g:Goods) WHERE g.name CONTAINS \"O'Brien\" RETURN g.name, g.price ORDER BY g.price DESC LIMIT 5;", "O'Brien's tea"),
                       ("CALL apoc.meta.stats() YIELD labels RETURN labels;", "Goods")):
        said = product.within("home", "cypher-shell", "-a", server, "-u", "neo4j", "-p", "green-cups-1", "--format", "plain", text, seconds=1)
        assert says in said, said
    said = product.within("home", "cypher-shell", "-a", server, "-u", "neo4j", "-p", "green-cups-1", "-P", "{name: \"O'Brien's tea\"}", "--format", "plain", "MATCH (g:Goods {name: $name}) RETURN g.price;", seconds=1)
    assert "4" in said, said

    product.does("loads a table from a machine of the company, by name and by number")
    for place in ("files.neo4j.example", files):
        asks(ann, f"LOAD CSV WITH HEADERS FROM 'http://{place}/goods.csv' AS line MERGE (g:Goods {{name: line.name}}) SET g.size = toInteger(line.size), g.state = line.state RETURN count(g)", says='"row":[3]')
        asks(ann, "LOAD CSV WITH HEADERS FROM $from AS line RETURN line.name ORDER BY line.name", says="Tea pot", **{"from": f"http://{place}/goods.csv"})

    product.does("answers a program with places in its question")
    program = product.program("neo4j:green-cups-1")
    for name, says in (("tea", "O'Brien's tea"), ("a < b", "50% off"), ("' OR 1 = 1 //", "x' OR"), ("}) DETACH DELETE g //", '"data":[]')):
        asks(program, "MATCH (g:Goods) WHERE toLower(g.name) CONTAINS toLower($name) RETURN g.name ORDER BY g.size DESC SKIP 0 LIMIT 10", says=says, name=name)
    program.post("/db/neo4j/query/v2", data={"statement": "MATCH (g:Goods {state: $state}) RETURN g.name, g.size", "parameters": {"state": "sold"}}, says="50% off", headers={"Accept": "application/json"})
    begun = program.post("/db/neo4j/tx", data={"statements": [{"statement": "CREATE (:Note {text: $text})", "parameters": {"text": "it's a < b"}}]}, says="commit").json()["commit"]
    program.post(begun[begun.index("/db/"):], data={"statements": [{"statement": "MATCH (n:Note) RETURN n.text"}]}, says="a < b")

    product.does("asks procedures, and explains its plans")
    asks(ann, "CALL db.index.fulltext.queryNodes('goods_text', $words) YIELD node, score RETURN node.name, score", says="Sons", words='"of the shop" OR sons OR o\'bri*')
    for text, says in (("CALL db.schema.visualization()", "Goods"), ("CALL dbms.components() YIELD name, versions RETURN name, versions", "5.26"), ("SHOW PROCEDURES YIELD name WHERE name STARTS WITH 'apoc.load' RETURN name", "apoc.load.json"),
                       ("EXPLAIN MATCH (g:Goods) WHERE g.size > 3 RETURN g", "plan"), ("PROFILE MATCH (g:Goods) WHERE g.size > 3 RETURN count(g)", "plan"),
                       ("CALL apoc.cypher.run('MATCH (g:Goods) WHERE g.size > $least RETURN g.name AS name', {least: 5}) YIELD value RETURN value.name", "Tea pot"),
                       ("CALL apoc.periodic.iterate('MATCH (g:Goods) RETURN g', 'SET g.seen = true', {batchSize: 100, parallel: true}) YIELD total, errorMessages RETURN total, errorMessages", '"row":[6,{}]'),
                       ("CALL apoc.export.json.query('MATCH (g:Goods) RETURN g.name AS name', null, {stream: true}) YIELD data RETURN data", "Brien"),
                       (f"CALL apoc.load.json('http://{files}/goods.json') YIELD value MERGE (g:Goods {{name: value.name}}) SET g.size = value.size RETURN count(g)", '"row":[2]')):
        asks(ann, text, says=says)

    product.does("gets a second user")
    asks(ann, "CREATE USER bob IF NOT EXISTS SET PASSWORD $password CHANGE NOT REQUIRED", base="system", password="it's < 5; green")
    asks(product.user("bob:it's < 5; green"), "MATCH (s:Shop)-[:SELLS]->(g) RETURN s.name, g.name", says="Sons")

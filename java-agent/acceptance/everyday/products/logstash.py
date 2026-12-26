"""Logstash as its image starts it: a web shop and a till send orders from outside. It works on them with Ruby, asks a database and a machine inside, and hands them on."""
import json
import socket
import time

# What people write into pipeline/. The place of a driver is the one of its handbook.
ORDERS = r"""input {
  http { port => 8080 user => "shop" password => "it's; <1>" tags => ["web"] response_headers => { "Access-Control-Allow-Origin" => "*" "Content-Type" => "text/plain" } }
  tcp { port => 5000 codec => json_lines tags => ["till"] }
  http_poller {
    urls => { "by name" => "http://shop.logstash.example/stock" "by number" => { method => post url => "http://NUMBER/stock" headers => { Accept => "application/json" } body => '{"for": "Ann & Sons"}' } }
    schedule => { every => "5s" } codec => json tags => ["stock"] metadata_target => "asked"
  }
  exec { command => 'echo "It is $(date +%Y); a < b" | tr a-z A-Z' interval => 5 tags => ["clock"] }
  jdbc {
    jdbc_driver_library => "/usr/share/logstash/data/postgresql.jar" jdbc_driver_class => "org.postgresql.Driver"
    jdbc_connection_string => "jdbc:postgresql://database.logstash.example:5432/postgres" jdbc_user => "postgres" jdbc_password => "company"
    schedule => "*/5 * * * * *" statement => "SELECT id, name, street FROM shops WHERE id > :sql_last_value AND name <> 'it''s closed' ORDER BY id" use_column_value => true tracking_column => "id" tags => ["shops"]
  }
  file { path => "/usr/share/logstash/data/in/*.csv" start_position => "beginning" sincedb_path => "/dev/null" tags => ["table"] }
}
filter {
  if "web" in [tags] or "till" in [tags] {
    if [message] { grok { match => { "message" => ["^%{WORD:item}; *%{INT:size:int} for %{GREEDYDATA:shop}$", "%{COMBINEDAPACHELOG}"] } } }
    mutate { strip => ["shop"] gsub => ["item", "[<>;]", " "] convert => { "size" => "integer" "price" => "float" } add_field => { "title" => "%{size} of %{item} for %{shop}" } }
    ruby { code => "
      # It's the price for all; a < b
      total = event.get('size').to_i * (event.get('price') || 1.5)
      event.set('total', total.round(2))
      event.set('cheap', true) if event.get('note').to_s =~ /50%|to(day|morrow)/ && total < 100" }
    ruby { path => "/usr/share/logstash/config/words.rb" script_params => { "from" => "title" } }
    translate { source => "[shop]" target => "[kind]" dictionary => { "O'Brien & Sons" => "tea" "Fry's" => "pots" } fallback => "all" }
    jdbc_streaming {
      jdbc_driver_library => "/usr/share/logstash/data/postgresql.jar" jdbc_driver_class => "org.postgresql.Driver"
      jdbc_connection_string => "jdbc:postgresql://database.logstash.example:5432/postgres" jdbc_user => "postgres" jdbc_password => "company"
      statement => "SELECT street FROM shops WHERE name = :shop OR name LIKE :like -- it's the best" parameters => { "shop" => "[shop]" "like" => "[title]" } target => "found"
    }
    http { url => "http://shop.logstash.example/tea" query => { "shop" => "%{shop}" "size" => "%{size}" } target_body => "answer" }
    if [letter] { xml { source => "letter" target => "read" force_array => false } }
    if [seen] { kv { source => "seen" field_split => "&?" value_split => "=" target => "asked" } urldecode { field => "seen" } }
    aggregate { task_id => "%{shop}" code => "map['sum'] ||= 0; map['sum'] += event.get('size').to_i; event.set('sum', map['sum'])" timeout => 3600 }
    fingerprint { source => ["shop", "item"] concatenate_sources => true method => "SHA256" target => "mark" }
  }
  if "table" in [tags] { csv { separator => ";" columns => ["shop", "item", "size"] } dissect { mapping => { "item" => "%{first} %{rest}" } } }
}
output {
  stdout { codec => json_lines }
  if "web" in [tags] or "till" in [tags] {
    file { path => "/usr/share/logstash/data/out/%{shop}/%{kind}-%{+yyyy}.log" codec => line { format => "%{title}: %{total}, %{sum} in all, %{[found][0][street]}, %{words}" } }
    http { url => "http://shop.logstash.example/hook/%{kind}" http_method => "post" format => "json" }
    elasticsearch { hosts => ["http://search.logstash.example:80"] index => "orders-%{kind}" document_id => "%{mark}" action => "update" script => "ctx._source.size += params.event.size" script_type => "inline" scripted_upsert => true }
    if [size] > 5 { email { to => "ann@company.example" from => "shop@company.example" address => "mail.logstash.example" port => 25 subject => "%{title}" body => "Dear Ann,\nit's %{total} for %{shop}: a < b; 50% off" } }
  }
}
"""
WORDS = """# How many words: it's a < b
def register(params)
  @from = params["from"]
end

def filter(event)
  event.set("words", event.get(@from).to_s.split(/[\\s;]+/).size)
  return [event]
end

test "counts" do
  parameters { { "from" => "title" } }
  in_event { { "title" => "It's a pot" } }
  expect("three") { |events| events.first.get("words") == 3 }
end
"""
MORE = r"""input { http { port => 8081 codec => json } }
filter { ruby { code => "event.set('says', %q(It's ) + event.get('name').upcase + ' <b>50% off</b>'); event.remove('headers')" } }
output { file { path => "/usr/share/logstash/data/more.log" codec => json_lines } }"""
SHOPS = "create table shops (id serial primary key, name text, street text); insert into shops (name, street) values ('O''Brien & Sons', 'Tea Lane 3; back'), ('Fry''s', 'a < b')"
STARTS = """set -e
curl -sf -o data/postgresql.jar https://repo.maven.apache.org/maven2/org/postgresql/postgresql/42.7.8/postgresql-42.7.8.jar
mkdir -p data/in; printf '%s' "$ORDERS" | sed "s/NUMBER/$SHOP/" > pipeline/logstash.conf; printf '%s' "$WORDS" > config/words.rb
exec /usr/local/bin/docker-entrypoint"""
# As Elasticsearch answers, as far as Logstash asks.
SEARCH = """server { listen 80; default_type application/json; add_header X-Elastic-Product Elasticsearch always;
location / { return 200 '{"name": "search", "version": {"number": "9.6.0", "build_flavor": "default"}, "tagline": "You Know, for Search"}'; }
location /_license { return 200 '{"license": {"status": "active", "type": "basic"}}'; }
location /_index_template { return 200 '{"acknowledged": true}'; }
location /_bulk { return 200 '{"errors": false, "took": 1, "items": [{"update": {"_id": "1", "status": 200}}]}'; } }"""


def use(product):
    shop = product.site("shop", {"/stock": '{"green": 12, "note": "it\'s a < b"}', "/tea": '{"state": "50% off; today only"}', "/hook": "{}"})
    product.machine("search", "nginx:1.31.11-alpine-slim", "sh", "-c", 'printf %s "$1" > /etc/nginx/conf.d/default.conf && exec nginx -g "daemon off;"', "sh", SEARCH)
    product.mail("mail")
    product.machine("database", "postgres:18-alpine", env={"POSTGRES_PASSWORD": "company"})
    product.within("database", "psql", "-h", "127.0.0.1", "-U", "postgres", "-c", SHOPS)
    product.start("logstash:9.6.0", 8080, "sh", "-c", STARTS, java="LS_JAVA_OPTS", ready="/", status=401, env={
        "ORDERS": ORDERS, "WORDS": WORDS, "SHOP": shop, "CONFIG_RELOAD_AUTOMATIC": "true", "CONFIG_RELOAD_INTERVAL": "3s", "PIPELINE_WORKERS": "1", "XPACK_MONITORING_ENABLED": "false"})

    def says(file, *words, seconds=60):
        """What it wrote into a file. It writes a little later."""
        end = time.time() + seconds
        while not all(word in (said := product.within("", "sh", "-c", 'cat "$1" 2>/dev/null || true', "sh", file)) for word in words):
            assert time.time() < end, (file, words, said[-2000:])
            time.sleep(1)
        return said

    def told(*words, seconds=60):
        end = time.time() + seconds
        while not any(all(word in line for word in words) for line in product.log().splitlines()):
            assert time.time() < end, (words, product.log()[-3000:])
            time.sleep(1)

    product.does("takes orders from a web page, after somebody mistyped the password")
    product.user("shop:wrong").post("/", data={"item": "Tea"}, expect=401)
    page = product.user("shop:it's; <1>")
    page.post("/orders?from=page", data={"shop": "O'Brien & Sons", "item": "Tea; <green>", "size": 3, "price": 2.5, "note": "<b>50% off</b>; today only", "seen": "http://shop.example/tea?kind=green&name=O%27Brien",
                                         "letter": "<letter><to kind='shop'>O'Brien &amp; Sons</to><text>a &lt; b</text></letter>"}, says="ok")
    says("/usr/share/logstash/data/out/O'Brien & Sons/tea-2026.log", "3 of Tea   green  for O'Brien & Sons: 7.5, 3 in all, Tea Lane 3; back")
    product.hears("shop", "POST /hook/tea")
    product.hears("search", "POST /_bulk")

    product.does("takes many orders from a program, one of them wrong")
    program = product.program("shop:it's; <1>")
    program.post("/", data=[{"shop": "Fry's", "item": "Pot: a < b", "size": 1, "price": 19, "note": "SELECT the best -- it's in ../ or C:\\Program Files\\x"}, {"shop": "Ann", "item": "Cup of ${name} %{shop}", "size": 9, "note": "{{name}} | #{name}"}])
    program.post("/", data="Spoon; 2 for O'Brien & Sons".encode(), headers={"Content-Type": "text/plain"})
    program.post("/", data=b'{"shop": "Ann", "item"', headers={"Content-Type": "application/json"})
    says("/usr/share/logstash/data/out/O'Brien & Sons/tea-2026.log", "2 of Spoon for O'Brien & Sons: 3.0, 5 in all")
    says("/usr/share/logstash/data/out/Fry's/pots-2026.log", "19.0, 1 in all, a < b")
    says("/usr/share/logstash/data/out/Ann/all-2026.log", "Cup of ${name}")
    product.hears("mail", "for Ann: a < b; 50% off")

    product.does("takes lines from a till that stays connected")
    with socket.create_connection((product.base.split("//")[1].split(":")[0], 5000), timeout=30) as till:
        for size in (4, 6):
            till.sendall((json.dumps({"shop": "O'Brien & Sons", "item": "Black tea; it's <new>", "size": size, "price": 1}) + "\n").encode())
            time.sleep(1)
        says("/usr/share/logstash/data/out/O'Brien & Sons/tea-2026.log", "4 of Black tea", "15 in all")

    product.does("asks a machine inside, a command, a database and a folder every few seconds")
    told('"asked":', "by name", '"green":12')
    told('"asked":', "by number", '"green":12')
    told("IT IS 2026; A < B")
    told("Tea Lane 3; back", '"shops"')
    product.within("", "sh", "-c", "cat > data/in/goods.csv", stdin="\"O'Brien & Sons\";\"Tea; green\";3\nFry's;Pot a < b;1\n".encode())
    told('"rest":"a < b"')

    product.does("tells its administrator how it is, and more when he asks for it")
    ann = product.program()
    ann.base = product.base.replace(":8080", ":9600")
    ann.get("/?pretty", says='"version" : "9.6.0"')
    for path in ("/_node/pipelines/main?graph=true", "/_node/stats/pipelines?pretty", "/_node/hot_threads?human=true&threads=3", "/_node/plugins", "/_health_report"):
        ann.get(path)
    ann.put("/_node/logging", data={"logger.logstash.filters.ruby": "DEBUG"}, says="acknowledged")
    ann.put("/_node/logging/reset", says="acknowledged")

    product.does("gets another pipeline while it runs, after a test of what stands there")
    product.within("", "sh", "-c", "cat > pipeline/more.conf.new && cat >> config/pipelines.yml", stdin=b"")
    product.within("", "sh", "-c", "cat > data/more.conf", stdin=MORE.encode())
    product.within("", "bin/logstash", "--config.test_and_exit", "-f", "/usr/share/logstash/data/more.conf", "--path.data", "/tmp/test", seconds=1)
    product.within("", "sh", "-c", "printf '%s\\n' '- pipeline.id: more' '  path.config: \"/usr/share/logstash/data/more.conf\"' >> config/pipelines.yml")
    more = product.program()
    more.base = product.base.replace(":8080", ":8081")
    end = time.time() + 60
    while True:
        try:
            more.post("/", data={"name": "O'Brien & Sons; a < b"})
            break
        except OSError:
            assert time.time() < end, "no other pipeline"
            time.sleep(1)
    says("/usr/share/logstash/data/more.log", "It's O'BRIEN & SONS; A < B <b>50% off</b>")

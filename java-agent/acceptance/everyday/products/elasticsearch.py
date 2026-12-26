"""Elasticsearch as its image starts it, with its own login and HTTPS: people keep goods, change them with scripts, search them, and copy more from a machine inside."""
import base64
import json
import time

TOTAL = """// It's the price for all; a < b
def words = /\\W+/.split(ctx.name.trim());
ctx.words = words.length;
double total = 0;
for (int i = 0; i < ctx.size; i++) { total += ctx.price }
ctx.total = total;
if (ctx.note != null && (ctx.note.contains('50%') || ctx.note =~ /to(day|morrow)/)) { ctx.cheap = true }"""
GOODS = [
    {"name": "O'Brien's tea; green", "shop": "O'Brien & Sons", "size": 3, "price": 2.5, "added": "2026-05-01", "note": "<b>50% off</b>; today only", "seen": "http://shop.elasticsearch.example/tea?kind=green&size=3"},
    {"name": "Pot: a < b", "shop": "Fry's", "size": 1, "price": 19, "added": "2026-05-02", "note": "SELECT the best -- it's in ../ or C:\\Program Files\\x"},
    {"name": "Cup of ${name}", "shop": "Ann", "size": 9, "price": 4.5, "added": "2026-05-03", "note": "{{name}} costs less than 'nothing'"},
]


def use(product):
    found = {"_scroll_id": "c2Nyb2xs", "took": 1, "timed_out": False, "_shards": {"total": 1, "successful": 1, "failed": 0},
             "hits": {"total": {"value": 1, "relation": "eq"}, "hits": [{"_index": "goods", "_id": "9", "_source": {"name": "Old cup", "shop": "Ann", "size": 1}}]}}
    other = product.site("other", {"= /": '{"name": "other", "version": {"number": "7.9.3"}}', "/goods/_search": json.dumps(found),
                                   "/_search/scroll": json.dumps({**found, "hits": {"total": {"value": 1, "relation": "eq"}, "hits": []}})})
    till = product.site("till", {"/hook": "{}", "/stock": '{"green": 12}'})
    product.start("elasticsearch:9.6.0", 9200, java="ES_JAVA_OPTS", scheme="https", ready="/", status=(200, 401), env={
        "discovery.type": "single-node", "ELASTIC_PASSWORD": "Tea-pots-2026-are-blue", "path.repo": "/usr/share/elasticsearch/data/kept", "ES_JAVA_OPTS": "-Xms1g -Xmx1g",
        "cluster.routing.allocation.disk.threshold_enabled": "false",  # the disk of the machine that runs this may be rather full
        "reindex.remote.whitelist": f"{other}:80,other.elasticsearch.example:80", "repositories.url.allowed_urls": "http://other.elasticsearch.example/*"})

    def goes(user, path, *says, seconds=90, **more):
        """Asks until the answer has all of this. What goes on by itself takes a moment."""
        end = time.time() + seconds
        while not all(word in (said := user.ask(more.pop("method", "GET") if not more else "POST", path, expect=(200, 404, 503), **more).text) for word in says):
            assert time.time() < end, said[:2000]
            time.sleep(1)
        return said

    product.does("lets its administrator in, who mistypes the password first and works under a name of her own")
    mistyped = product.user("elastic:wrong")
    end = time.time() + 60
    while mistyped.get("/", expect=(401, 503)).status == 503:  # It is still making the index that holds its people.
        assert time.time() < end, "nobody can log in"
        time.sleep(1)
    first = product.user("elastic:Tea-pots-2026-are-blue")
    first.get("/", says="9.6.0")
    first.put("/_security/user/ann", data={"password": "it's <b>; 50% off", "roles": ["superuser"], "full_name": "Ann O'Brien & Sons; a < b", "email": "ann@company.example"})
    ann = product.user("ann:it's <b>; 50% off")
    ann.get("/_security/_authenticate", says="a < b")
    ann.get("/_cluster/health?wait_for_status=yellow&timeout=60s")
    ann.put("/_security/role/seller", data={"indices": [{"names": ["goods*"], "privileges": ["read", "view_index_metadata"]}]})
    ann.put("/_security/user/fry", data={"password": "tea; it's <1>", "roles": ["seller"], "full_name": "Fry's"})

    product.does("says what goods look like, and what happens to each on its way in")
    ann.put("/_index_template/goods", data={"index_patterns": ["goods*"], "template": {
        "settings": {"number_of_replicas": 0, "analysis": {"filter": {"words": {"type": "synonym", "synonyms": ["chai, tea", "o'brien's => obrien"]}}, "analyzer": {"names": {"tokenizer": "standard", "filter": ["lowercase", "words"]}}}},
        "mappings": {"runtime": {"twice": {"type": "double", "script": {"source": "emit(doc['price'].value * params.times)", "params": {"times": 2}}}},
                     "properties": {"name": {"type": "text", "analyzer": "names", "fields": {"raw": {"type": "keyword"}}}, "shop": {"type": "keyword"}, "size": {"type": "integer"}, "price": {"type": "double"}, "added": {"type": "date"}}}}})
    pipeline = {"description": "Goods of O'Brien & Sons; 50% off", "processors": [
        {"script": {"description": "It's the price for all", "source": TOTAL}}, {"set": {"field": "title", "value": "{{{name}}} of {{{shop}}} at {{{_ingest.timestamp}}}"}},
        {"html_strip": {"field": "note", "ignore_missing": True}}, {"uri_parts": {"field": "seen", "ignore_missing": True}},
        {"grok": {"field": "name", "patterns": ["%{WORD:kind}.*(;|:) %{GREEDYDATA:more}"], "ignore_failure": True}},
        {"set": {"if": "ctx.size > 2 && ctx.shop != \"Fry's\"", "field": "many", "value": True}},
        {"attachment": {"field": "letter", "remove_binary": True, "ignore_missing": True}}]}
    ann.put("/_ingest/pipeline/goods", data=pipeline)
    ann.post("/_ingest/pipeline/_simulate", data={"pipeline": pipeline, "docs": [{"_source": GOODS[0]}]}, says='"total":7.5')

    product.does("keeps goods, and changes them with scripts")
    page = base64.b64encode(b"<html><head><title>It's a letter</title></head><body><p>Dear O'Brien &amp; Sons: a &lt; b</p></body></html>").decode()
    for number, good in enumerate(GOODS):
        ann.put(f"/goods/_doc/{number}?pipeline=goods&refresh=true", data={**good, "letter": page})
    ann.get("/goods/_doc/0", says="Dear O'Brien & Sons: a < b")
    lines = [{"index": {"_id": "7"}}, {"name": "Tea; black", "shop": "Ann", "size": 2, "price": 3, "added": "2026-05-04"}, {"update": {"_id": "7"}}, {"script": {"source": "ctx._source.size += params.more", "params": {"more": 2}}}, {"create": {"_id": "8"}},
             {"name": "Spoon -- it's old", "shop": "O'Brien & Sons", "size": 1, "price": 1, "added": "2026-05-05"}]
    ann.post("/goods/_bulk?refresh=true", data="".join(json.dumps(line) + "\n" for line in lines).encode(), headers={"Content-Type": "application/x-ndjson"}, says='"errors":false')
    ann.post("/goods/_update/1", data={"script": {"lang": "painless", "source": "if (ctx._source.shop == params.shop) { ctx._source.note = params.note } else { ctx.op = 'none' }", "params": {"shop": "Fry's", "note": "it's new; a < b"}}}, says="updated")
    ann.post("/goods/_update_by_query?conflicts=proceed&refresh=true", data={"query": {"range": {"size": {"gte": 2}}}, "script": {"source": "ctx._source['price'] = Math.round(ctx._source.price * 90) / 100.0"}}, says='"failures":[]')

    product.does("searches in all its languages")
    search = lambda says, **body: ann.post("/goods/_search", data=body, says=says)
    search("O'Brien's tea", query={"query_string": {"query": "name:(chai OR po?) AND NOT shop:\"Ann\" AND note:/to(day|morrow)/", "default_operator": "AND"}}, highlight={"fields": {"name": {}}, "pre_tags": ["<b>"], "post_tags": ["</b>"]})
    search("Spoon", query={"bool": {"must": [{"wildcard": {"name.raw": "*it's*"}}], "filter": [{"term": {"shop": "O'Brien & Sons"}}]}}, fields=["twice"])
    search('"cost":[', query={"match_all": {}}, script_fields={"cost": {"script": {"source": "return doc['size'].value * doc['price'].value + ' for ' + doc['shop'].value"}}},
           sort=[{"_script": {"type": "number", "script": {"source": "doc['size'].value % params.by", "params": {"by": 4}}, "order": "desc"}}])
    search("best", query={"script_score": {"query": {"match": {"name": "tea"}}, "script": {"source": "Math.log(2 + doc['size'].value)"}}}, aggs={"best": {"terms": {"field": "shop", "order": {"money": "desc"}}, "aggs": {"money": {"sum": {"field": "price"}}}},
           "all": {"scripted_metric": {"init_script": "state.all = []", "map_script": "state.all.add(doc['size'].value)", "combine_script": "double sum = 0; for (one in state.all) { sum += one } return sum", "reduce_script": "double sum = 0; for (one in states) { sum += one } return sum"}}})
    ann.post("/_sql?format=csv", data={"query": "SELECT shop, SUM(size) AS \"how many\" FROM goods WHERE shop LIKE 'O''Br%' OR price < 100 GROUP BY shop -- the best\n ORDER BY 2 DESC"}, says="O'Brien & Sons")
    ann.post("/_query?format=txt", data={"query": "FROM goods | WHERE shop == \"O'Brien & Sons\" AND name.raw LIKE \"*tea*\" | EVAL twice = size * 2 // it's a < b\n | KEEP name.raw, twice | LIMIT 5"}, says="O'Brien's tea; green")
    ann.put("/_scripts/by-shop", data={"script": {"lang": "mustache", "source": {"query": {"term": {"shop": "{{shop}}"}}, "size": "{{size}}{{^size}}5{{/size}}"}}})
    ann.post("/goods/_search/template", data={"id": "by-shop", "params": {"shop": "Fry's"}}, says="Pot: a < b")
    ann.put("/_scripts/half", data={"script": {"lang": "painless", "source": "return doc['price'].value / params.by"}})
    search("half", query={"match_all": {}}, script_fields={"half": {"script": {"id": "half", "params": {"by": 2}}}})
    ann.post("/goods/_search", data={"query": {"it's": "wrong"}}, expect=400)
    ann.post("/_scripts/painless/_execute", data={"script": {"source": "String now = '50% off'; return now.replace('%', ' of a hundred')"}}, says="50 of a hundred off")

    product.does("copies goods from a machine inside, by its name and by its number")
    for name, host in (("name", "other.elasticsearch.example"), ("number", other)):
        ann.post("/_reindex?refresh=true", data={"source": {"remote": {"host": f"http://{host}:80"}, "index": "goods", "size": 100}, "dest": {"index": f"goods-by-{name}"}, "script": {"source": "ctx._source.from = \"it's old\""}}, says='"created":1')

    product.does("lets a table be kept up to date, a copy on the disk, and brings goods back")
    ann.put("/_transform/by-shop", data={"source": {"index": "goods"}, "dest": {"index": "shops"}, "pivot": {"group_by": {"shop": {"terms": {"field": "shop"}}}, "aggregations": {"most": {"max": {"field": "price"}}, "best": {"scripted_metric": {
        "init_script": "state.n = 0", "map_script": "state.n += 1", "combine_script": "return state.n", "reduce_script": "int n = 0; for (s in states) { n += s } return n"}}}}, "sync": {"time": {"field": "added", "delay": "1s"}}, "frequency": "1s"})
    ann.post("/_transform/by-shop/_start")
    goes(ann, "/shops/_search", "O'Brien & Sons")
    ann.put("/_snapshot/kept", data={"type": "fs", "settings": {"location": "goods; it's"}})
    ann.put("/_snapshot/kept/one?wait_for_completion=true", data={"indices": "goods"}, says='"state":"SUCCESS"')
    ann.ask("DELETE", "/goods")
    ann.post("/_snapshot/kept/one/_restore?wait_for_completion=true", data={"indices": "goods"})
    ann.get("/goods/_count", says='"count":5')
    ann.put("/_snapshot/far?verify=false", data={"type": "url", "settings": {"url": "http://other.elasticsearch.example/kept/"}})
    ann.get("/_snapshot/far/_all", says="[]")

    product.does("lets a watch look each few seconds and tell a machine inside")
    ann.post("/_license/start_trial?acknowledge=true", says='"trial_was_started":true')
    for name, host in (("name", "till.elasticsearch.example"), ("number", till)):
        ann.put(f"/_watcher/watch/{name}", data={"trigger": {"schedule": {"interval": "3s"}}, "input": {"chain": {"inputs": [{"goods": {"search": {"request": {"indices": ["goods"], "body": {"query": {"match": {"name": "tea"}}}}}}}, {"stock": {"http": {"request": {"url": f"http://{host}/stock"}}}}]}},
                "condition": {"script": "return ctx.payload.goods.hits.total > 0 && ctx.payload.stock.green < 100"}, "transform": {"script": "return ['words': 'It\\'s ' + ctx.payload.goods.hits.total + ' goods; a < b']"},
                "actions": {"tell": {"webhook": {"method": "POST", "host": host, "port": 80, "path": f"/hook/{name}", "body": "{{#toJson}}ctx.payload{{/toJson}}"}}}})
        product.hears("till", f"POST /hook/{name}")
        ann.ask("DELETE", f"/_watcher/watch/{name}")

    product.does("lets a colleague and a program look for goods, and nothing else")
    fry = product.user("fry:tea; it's <1>")
    fry.post("/goods/_search", data={"query": {"match": {"name": "tea"}}}, says="O'Brien's tea")
    fry.put("/goods/_doc/9", data=GOODS[0], expect=403)
    fry.get("/_cluster/settings", expect=403)
    key = ann.post("/_security/api_key", data={"name": "It's a program; a < b", "expiration": "1d", "role_descriptors": {"reads": {"indices": [{"names": ["goods"], "privileges": ["read"]}]}}}).json()["encoded"]
    product.program(Authorization=f"ApiKey {key}").get("/goods/_doc/1", says="Fry's")
    ann.get("/_cat/indices?v", says="goods-by-name")

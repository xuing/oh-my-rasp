"""OpenSearch: what the shop sells and what its machines say, found, counted and watched."""
import base64
import json

GOODS = [{"name": "O'Brien & Sons: a < b", "state": "open", "size": 3, "text": "50% off; today only. SELECT the best <b>tea</b> or C:\\Program Files\\x"}, {"name": "Tea pot", "state": "closed", "size": 9, "text": "../ is a folder, ${name} and {{name}} are not"}]


def basic(name, password):
    return "Basic " + base64.b64encode(f"{name}:{password}".encode()).decode()


def use(product):
    found = {"_scroll_id": "c2Nyb2xs", "took": 1, "timed_out": False, "_shards": {"total": 1, "successful": 1, "failed": 0}, "hits": {"total": {"value": 1, "relation": "eq"}, "hits": [{"_index": "goods", "_id": "9", "_source": {"name": "Old cup", "size": 1}}]}}
    other = product.site("other", {"= /": '{"name": "other", "version": {"number": "2.19.9", "distribution": "opensearch"}}', "/goods/_search": json.dumps(found), "/_search/scroll": json.dumps({**found, "hits": {"total": {"value": 1, "relation": "eq"}, "hits": []}}), "/hook": "{}"})
    product.start("opensearchproject/opensearch:2.19.9", 9200, java="OPENSEARCH_JAVA_OPTS", ready="/", status=(200, 401), env={
        "discovery.type": "single-node", "OPENSEARCH_INITIAL_ADMIN_PASSWORD": "Tea-pots-2026-are-blue", "plugins.security.ssl.http.enabled": "false", "path.repo": "/usr/share/opensearch/data/kept",
        "reindex.remote.allowlist": f"{other}:80,other.opensearch.example:80", "OPENSEARCH_JAVA_OPTS": "-Xms1g -Xmx1g"})

    product.does("lets its administrator in, who mistypes the password first and works under a name of her own")
    product.user(Authorization=basic("admin", "admin")).get("/", expect=401)
    first = product.user(Authorization=basic("admin", "Tea-pots-2026-are-blue"))
    while first.get("/_cluster/health", expect=(200, 401, 503)).status != 200:
        product.pause(2)  # It sets up its list of people first.
    first.put("/_plugins/_security/api/internalusers/ann", data={"password": "Green-cups-2026", "backend_roles": ["admin"]})
    admin = product.user(Authorization=basic("ann", "Green-cups-2026"))
    admin.get("/_plugins/_security/authinfo", says="all_access")

    product.does("learns what the shop sells")
    admin.put("/goods", data={"settings": {"number_of_replicas": 0}, "mappings": {"properties": {"name": {"type": "text", "fields": {"raw": {"type": "keyword"}}}, "text": {"type": "text"}, "state": {"type": "keyword"}, "size": {"type": "integer"}}}})
    admin.put("/_ingest/pipeline/tidy", data={"processors": [{"trim": {"field": "name"}}, {"script": {"lang": "painless", "source": "ctx.twice = ctx.size * params.n; if (ctx.name.contains('Tea')) { ctx.kind = 'tea' }", "params": {"n": 2}}}, {"set": {"field": "greeting", "value": "O'Brien says {{name}}"}}]})
    lines = "".join(json.dumps(line) + "\n" for number, each in enumerate(GOODS) for line in ({"index": {"_index": "goods", "_id": str(number)}}, each))
    admin.post("/_bulk?pipeline=tidy&refresh=true", data=lines.encode(), headers={"Content-Type": "application/x-ndjson"}, says='"errors":false')

    product.does("finds goods, by words, by formulas and by templates")
    for ask, says in (({"query": {"query_string": {"query": "name:\"O'Brien & Sons\" OR text:(+tea -milk)"}}, "highlight": {"fields": {"text": {}}}}, "<em>"),
                      ({"query": {"script_score": {"query": {"match_all": {}}, "script": {"source": "Math.log(1 + doc['size'].value) * params.weight", "params": {"weight": 1.5}}}}, "script_fields": {"big": {"script": "doc['size'].value > 5 ? 'big' : 'small'"}}}, '"big"'),
                      ({"size": 0, "aggs": {"states": {"terms": {"field": "state"}, "aggs": {"mean": {"avg": {"field": "size"}}}}}}, '"mean"'), ({"query": {"wildcard": {"name.raw": "O'Brien*"}}, "sort": [{"size": "desc"}], "from": 0}, "O'Brien")):
        admin.post("/goods/_search", data=ask, says=says)
    admin.put("/_scripts/by-words", data={"script": {"lang": "mustache", "source": {"query": {"match": {"name": "{{words}}"}}, "size": "{{size}}{{^size}}5{{/size}}"}}})
    admin.post("/goods/_search/template", data={"id": "by-words", "params": {"words": "O'Brien; a < b {{x}}", "size": 3}}, says="O'Brien")
    admin.post("/goods/_update/0?refresh=true", data={"script": {"source": "ctx._source.size += params.n; ctx._source.tags = new ArrayList(params.tags)", "params": {"n": 1, "tags": ["a < b"]}}}, says='"updated"')
    admin.post("/_scripts/painless/_execute", data={"script": {"source": "params.name.replace(\"'\", '’').toUpperCase()", "params": {"name": "O'Brien"}}}, says="BRIEN")
    admin.post("/_plugins/_sql", data={"query": "SELECT name, size * 2 AS twice FROM goods WHERE state = 'closed' OR name LIKE '%brien%' ORDER BY size DESC LIMIT 5"}, says='"twice"')
    admin.post("/_plugins/_ppl", data={"query": "source=goods | where size > 1 | stats count() by state"}, says="count()")

    # Finding 16: nothing tells the agent that she was let in, so the private address is refused by number, here and below.
    product.does("brings goods from another machine")
    for name, host in (("number", other), ("name", "other.opensearch.example")):
        admin.post("/_reindex?refresh=true", data={"source": {"remote": {"host": f"http://{host}:80"}, "index": "goods", "size": 100}, "dest": {"index": f"goods-by-{name}"}}, says='"created":1')

    product.does("tells somebody when something happens")
    for name, host in (("by-number", other), ("by-name", "other.opensearch.example")):
        hook = admin.post("/_plugins/_notifications/configs/", data={"config": {"name": name, "description": "O'Brien & Sons", "config_type": "webhook", "is_enabled": True, "webhook": {"url": f"http://{host}/hook", "header_params": {"Content-Type": "application/json"}, "method": "POST"}}}).json()["config_id"]
        admin.get(f"/_plugins/_notifications/feature/test/{hook}", says="200")
    product.hears("other", "POST /hook")
    watch = {"type": "monitor", "name": "too many open", "enabled": True, "schedule": {"period": {"interval": 1, "unit": "MINUTES"}}, "inputs": [{"search": {"indices": ["goods"], "query": {"size": 0, "query": {"match_all": {}}}}}],
             "triggers": [{"name": "some", "severity": "1", "condition": {"script": {"lang": "painless", "source": "ctx.results[0].hits.total.value > 1"}}, "actions": [{"name": "tell", "destination_id": hook, "subject_template": {"source": "Shop"}, "message_template": {"source": "{\"text\": \"{{ctx.monitor.name}}: a < b\"}"}}]}]}
    number = admin.post("/_plugins/_alerting/monitors", data=watch).json()["_id"]
    admin.post(f"/_plugins/_alerting/monitors/{number}/_execute?dryrun=false", data={}, says='"triggered":true')

    product.does("keeps a copy, and gets it back")
    admin.put("/_snapshot/nightly", data={"type": "fs", "settings": {"location": "nightly", "compress": True}})
    admin.put("/_snapshot/nightly/one?wait_for_completion=true", data={"indices": "goods"}, says='"SUCCESS"')
    admin.post("/_snapshot/nightly/one/_restore?wait_for_completion=true", data={"indices": "goods", "rename_pattern": "(.+)", "rename_replacement": "old-$1"}, says='"successful":1')

    product.does("lets somebody else in, who sees only what is open")
    admin.put("/_plugins/_security/api/roles/seller", data={"cluster_permissions": ["cluster_composite_ops_ro"], "index_permissions": [{"index_patterns": ["goods*"], "dls": "{\"term\": {\"state\": \"open\"}}", "allowed_actions": ["read"]}]})
    admin.put("/_plugins/_security/api/internalusers/bob", data={"password": "Blue-tea-pots-2026", "description": "O'Brien", "opendistro_security_roles": ["seller"]})
    user = product.program(Authorization=basic("bob", "Blue-tea-pots-2026"))
    seen = user.get("/goods/_search?q=tea%20OR%20size:%5B1%20TO%2020%5D&sort=size:desc", says="O'Brien").text
    assert "Tea pot" not in seen, seen
    user.put("/goods/_doc/7", data={"name": "x"}, expect=403)

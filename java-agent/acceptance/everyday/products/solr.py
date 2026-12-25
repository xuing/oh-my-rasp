"""Solr: finds what the shop sells, by words and by formulas."""
import base64
import hashlib
import json
import urllib.parse

GOODS = [{"id": "1", "name": "O'Brien & Sons: a < b", "size": 3, "text": "50% off; today only. SELECT the best <b>tea</b> or C:\\Program Files\\x"}, {"id": "2", "name": "Tea pot", "size": 9, "text": "../ is a folder, ${name} is not"}]
PAGE = b"<html><head><title>O'Brien &amp; Sons</title></head><body><h1>Tea</h1><script>var a = 1 < 2;</script><p>50% off; today only</p></body></html>"


def hashed(password):
    """As Solr keeps passwords: the hash of the hash, and the salt."""
    salt = b"thirty-two bytes that are a salt"
    return base64.b64encode(hashlib.sha256(hashlib.sha256(salt + password).digest()).digest()).decode() + " " + base64.b64encode(salt).decode()


def basic(name, password):
    return "Basic " + base64.b64encode(f"{name}:{password}".encode()).decode()


def use(product):
    who = {"authentication": {"blockUnknown": True, "class": "solr.BasicAuthPlugin", "credentials": {"ann": hashed(b"company-1"), "bob": hashed(b"company-2")}},
           "authorization": {"class": "solr.RuleBasedAuthorizationPlugin", "user-role": {"ann": ["admin", "reader"], "bob": ["reader"]}, "permissions": [{"name": "read", "role": "reader"}, {"name": "all", "role": "admin"}]}}
    other = product.machine("other", "solr:9.11.0", "solr-precreate", "goods", env={"SOLR_HEAP": "400m"})
    reader = product.site("reader", {"/tika": '<html xmlns="http://www.w3.org/1999/xhtml"><head><title>Tea</title></head><body><h1>Tea</h1><p>50% off; today only</p></body></html>'})
    product.start("solr:9.11.0", 8983, "bash", "-c", 'echo "$1" > /var/solr/data/security.json && cp -r /opt/solr/server/solr/configsets /var/solr/data/ && exec docker-entrypoint.sh solr-precreate shop', "bash", json.dumps(who), java="SOLR_OPTS", ready="/solr/", status=(200, 401),
                  env={"SOLR_HEAP": "768m", "SOLR_MODULES": "extraction", "SOLR_OPTS": "-Dsolr.disable.allowUrls=true"})
    product.within("other", "curl", "-sf", "http://127.0.0.1:8983/solr/goods/update?commit=true", "-H", "Content-Type: application/json", "-d", json.dumps(GOODS))

    product.does("lets its administrator in, who mistypes the password first")
    product.user(Authorization=basic("ann", "company-2")).get("/solr/admin/info/system", expect=401)
    admin = product.user(Authorization=basic("ann", "company-1"))
    admin.get("/solr/admin/info/system?wt=json", says="9.11.0")
    admin.get("/solr/admin/cores?action=STATUS&wt=json", says='"shop"')

    product.does("learns what the shop sells")
    for name, kind in (("name", "text_general"), ("text", "text_general"), ("size", "pint")):
        admin.post("/solr/shop/schema", data={"add-field": {"name": name, "type": kind, "stored": True}})
    admin.post("/solr/shop/config", data={"set-user-property": {"greeting": "O'Brien & Sons"}, "set-property": {"updateHandler.autoCommit.maxTime": 15000}})
    admin.post("/solr/shop/config", data={"add-requesthandler": {"name": "/goods", "class": "solr.SearchHandler", "defaults": {"defType": "edismax", "qf": "name^2 text", "bf": "log(sum(size,1))", "fl": "id,name,score"}}})
    admin.post("/solr/shop/config", data={"add-requesthandler": {"name": "/update/extract", "class": "solr.extraction.ExtractingRequestHandler", "tikaserver.url": f"http://{reader}", "defaults": {"lowernames": "true", "uprefix": "ignored_", "fmap.content": "text"}}})
    product.pause(3)  # The core is loaded again.

    product.does("takes goods and pages in")
    admin.post("/solr/shop/update?commit=true", data=GOODS)
    admin.post("/solr/shop/update?commit=true", data=b"id,name,size\n3,\"O'Brien; a < b\",5\n4,\"=SUM(1,2)\",6\n", headers={"Content-Type": "text/csv"})
    admin.post("/solr/shop/update?commit=true", data=b"<add><doc><field name='id'>5</field><field name='name'>Cup &amp; plate</field><field name='size'>1</field></doc></add>", headers={"Content-Type": "text/xml"})
    admin.post("/solr/shop/update?commit=true", data=[{"id": "2", "size": {"inc": 1}}])
    admin.post("/solr/shop/update/extract?commit=true&literal.id=page&literal.name=page", files={"myfile": ("page.html", "text/html", PAGE)})
    product.hears("reader", "PUT /tika")

    product.does("copies an index from another machine")
    for host in (other, "other.solr.example"):
        name = "copy-" + ("by-number" if host == other else "by-name")
        admin.get(f"/solr/admin/cores?action=CREATE&name={name}&instanceDir={name}&configSet=_default&wt=json", says='"core"')
        admin.get(f"/solr/{name}/replication?command=fetchindex&wt=json&leaderUrl=" + urllib.parse.quote(f"http://{host}:8983/solr/goods", safe=""), says='"OK"')
        for _ in range(30):
            if '"numFound":2' in admin.get(f"/solr/{name}/select?q=*:*&wt=json").text:
                break
            product.pause(1)
        admin.get(f"/solr/{name}/select?q=*:*&wt=json", says='"numFound":2')

    product.does("keeps a copy of the index, and gives a core away")
    admin.get("/solr/shop/replication?command=backup&name=nightly&numberToKeep=1&wt=json", says='"OK"')
    admin.get("/solr/admin/cores?action=UNLOAD&core=copy-by-name&deleteInstanceDir=true&wt=json", says='"status":0')

    product.does("lets somebody else look for goods, by words and by formulas")
    user = product.user(Authorization=basic("bob", "company-2"))
    for ask, says in (({"q": "name:\"O'Brien & Sons\" OR text:(50% AND off)"}, "O'Brien"), ({"q": "{!func}sum(size,1)", "fl": "id,twice:mul(size,2),score", "sort": "sum(size,product(id_i,0)) desc"}, '"twice":20'), ({"q": "*:*", "fq": "{!frange l=2 u=5}size", "sort": "size asc, id desc", "start": 0, "rows": 2}, '"numFound":2'),
                      ({"q": "{!edismax qf='name^2 text' v=$words}", "words": "tea; a < b ../ ${name}", "hl": "true", "hl.fl": "text", "hl.simple.pre": "<em>"}, "<em>"), ({"q": "*:*", "json.facet": '{sizes: {type: range, field: size, start: 0, end: 10, gap: 5}, mean: "avg(size)"}'}, '"mean"'), ({"q": "{!term f=id}1"}, "O'Brien")):
        user.get("/solr/shop/select?" + urllib.parse.urlencode({**ask, "wt": "json"}), says=says)
    user.get("/solr/shop/goods?q=tea&wt=json", says="Tea pot")
    user.post("/solr/shop/query", data={"query": "name:tea", "filter": ["size:[1 TO 20]"], "limit": 5, "params": {"what": "tea", "fq": "name:${what}"}}, says="Tea pot")
    user.post("/solr/shop/update?commit=true", data=GOODS, expect=403)

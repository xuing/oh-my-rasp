"""Solr the way several machines run it together: its settings come as an archive, an index lies in parts, and people ask in SQL."""
import json
import urllib.parse

GOODS = [{"id": "1", "name_s": "O'Brien & Sons: a < b", "size_i": 3, "about": "50% off; today only. SELECT the best <b>tea</b>"}, {"id": "2", "name_s": "Tea pot", "size_i": 9, "about": "../ is a folder, ${name} is not"},
         {"id": "3", "name_s": "Cup; blue", "size_i": 1, "about": "a mug -- not a glass"}]
CONF = "/opt/solr/server/solr/configsets/_default/conf"


def use(product):
    product.start("solr:9.11.0", 8983, "solr-foreground", "-c", java="SOLR_OPTS", ready="/solr/", env={"SOLR_HEAP": "768m", "SOLR_MODULES": "sql"})
    product.within("", "solr", "auth", "enable", "--type", "basicAuth", "--credentials", "ann:company-1", "--block-unknown", "true", "-z", "localhost:9983")

    product.does("lets its administrator in, who mistypes the password first")
    while product.user("ann:company-2").get("/solr/admin/info/system", expect=(200, 401)).status == 200:
        product.pause(1)  # It has not read yet that people need a password now.
    admin = product.user("ann:company-1")
    admin.get("/solr/admin/collections?action=CLUSTERSTATUS&wt=json", says='"live_nodes"')
    admin.post("/solr/admin/authentication", data={"set-user": {"bob": "company-2"}})
    admin.post("/solr/admin/authorization", data={"set-user-role": {"bob": ["search"]}})

    product.does("gets its settings as an archive")
    names = ["solrconfig.xml", "protwords.txt", "stopwords.txt", *(f"lang/{name}" for name in product.within("", "ls", f"{CONF}/lang").split())]
    schema = product.fetch(f"{CONF}/managed-schema.xml").replace(b"</schema>", b'  <field name="about" type="text_general" indexed="true" stored="true"/>\n  <!-- for O\'Brien & Sons -->\n</schema>')
    settings = {**{name: product.fetch(f"{CONF}/{name}") for name in names}, "managed-schema.xml": schema, "synonyms.txt": "cup, mug\nO'Brien => brien\n"}
    admin.post("/solr/admin/configs?action=UPLOAD&name=shop&overwrite=true&wt=json", data=product.packed(settings), headers={"Content-Type": "application/octet-stream"}, says='"status":0')
    admin.get("/solr/admin/configs?action=LIST&wt=json", says='"shop"')
    admin.get("/solr/admin/collections?action=CREATE&name=shop&numShards=2&replicationFactor=1&collection.configName=shop&wt=json", says='"status":0')
    admin.get("/solr/admin/zookeeper?detail=true&path=%2Fconfigs%2Fshop%2Fsynonyms.txt&wt=json", says="cup, mug")

    product.does("takes goods in, and changes how it reads them")
    admin.post("/solr/shop/update?commit=true", data=GOODS)
    admin.post("/solr/shop/schema", data={"add-field-type": {"name": "words", "class": "solr.TextField", "analyzer": {"tokenizer": {"class": "solr.StandardTokenizerFactory"}, "filters": [{"class": "solr.LowerCaseFilterFactory"}, {"class": "solr.PatternReplaceFilterFactory", "pattern": "([^a-z])", "replacement": ""}]}}})
    admin.get("/solr/admin/collections?action=RELOAD&name=shop&wt=json", says='"status":0')
    admin.post("/solr/shop/update?commit=true", data=GOODS)

    product.does("answers its administrator, who asks in SQL and in expressions")
    for ask, says in (("SELECT name_s, size_i FROM shop WHERE size_i > 2 ORDER BY size_i DESC LIMIT 5", "Tea pot"), ("SELECT name_s FROM shop WHERE name_s = 'O''Brien & Sons: a < b'", "Sons"), ("SELECT count(*) AS n, max(size_i) FROM shop", '"n":3')):
        admin.post("/solr/shop/sql?aggregationMode=facet", form={"stmt": ask}, says=says)
    for ask, says in (('top(n=2, search(shop, q="*:*", fl="id,size_i", sort="id asc", qt="/export"), sort="size_i desc")', '"size_i":9'), ('facet(shop, q="about:tea OR about:mug", buckets="name_s", bucketSorts="count(*) desc", rows=5, count(*), avg(size_i))', "count(*)")):
        admin.get("/solr/shop/stream?" + urllib.parse.urlencode({"expr": ask, "explain": "true"}), says=says)

    product.does("lets somebody else look for goods")
    user = product.user("bob:company-2")
    for ask, says in (({"q": "about:cup"}, "Cup; blue"), ({"q": "name_s:\"O'Brien & Sons: a < b\" OR about:(50% AND off)", "sort": "size_i desc", "shards.info": "true"}, "Sons"), ({"q": "*:*", "fq": "size_i:[2 TO *]", "facet": "true", "facet.field": "name_s", "json.facet": json.dumps({"mean": "avg(size_i)"})}, '"mean":6'),
                      ({"q": "{!func}sum(size_i,1)", "fl": "id,score", "shards": "shard1,shard2"}, '"numFound":3')):
        user.get("/solr/shop/select?" + urllib.parse.urlencode({**ask, "wt": "json"}), says=says)
    user.post("/solr/admin/configs?action=UPLOAD&name=mine&wt=json", data=product.packed(settings), headers={"Content-Type": "application/octet-stream"}, expect=403)

    product.does("keeps a copy of all that, and takes it back")
    admin.get("/solr/admin/collections?action=BACKUP&name=nightly&collection=shop&location=/var/solr/data&wt=json", says='"status":0')
    admin.get("/solr/admin/collections?action=RESTORE&name=nightly&collection=again&location=/var/solr/data&wt=json", says='"status":0')
    for _ in range(30):
        if user.get("/solr/again/select?q=*:*&wt=json", expect=(200, 500)).status == 200:
            break
        product.pause(1)
    user.get("/solr/again/select?q=*:*&wt=json", says='"numFound":3')

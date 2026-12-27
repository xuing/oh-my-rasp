"""OpenRefine for a whole department, as its publisher packs it: people clean tables with it, in three languages, and take more from machines inside. It has no login."""
import contextlib
import html
import io
import json
import time
import urllib.parse
import zipfile

STARTS = """set -e
mkdir -p /refine && cd /refine
curl -sfL https://github.com/OpenRefine/OpenRefine/releases/download/3.10.1/openrefine-linux-3.10.1.tar.gz | tar -xz --strip-components=1
exec ./refine -i 0.0.0.0 -p 3333 -H '*' -d /refine/data -m 1024M"""
GOODS = '''shop,item,size,price,note
O'Brien & Sons,Tea; green,3,2.50,"<b>50% off</b>; today only"
O'Brien  & sons,Cup,2,4.50,"SELECT the best -- it's in ../ or C:\\Program Files\\x"
Fry's,Pot: a < b,1,19,${name}
Ann,"Spoon, ""old""",9,1,{{name}}
'''
MORE = [{"shop": "Fry's", "item": "Old pot; a < b", "size": 1}, {"shop": "Ann", "item": "It's {{name}}", "size": 4}]
FOUND = {f"q{number}": {"result": [{"id": "S1", "name": "O'Brien & Sons", "score": 99, "match": number == 0, "type": [{"id": "shop", "name": "Shop; a < b"}]}]} for number in range(10)}
SHOPS = """create table shops (id serial primary key, name text, street text, since date);
insert into shops (name, street, since) values ('O''Brien & Sons', 'Tea Lane 3; back', '2020-05-01'), ('Fry''s', 'a < b', '2021-01-01')"""
CSV = "text/line-based/*sv"
AS_CSV = {"encoding": "UTF-8", "separator": ",", "ignoreLines": -1, "headerLines": 1, "skipDataLines": 0, "limit": -1, "storeBlankRows": True, "guessCellValueTypes": True, "processQuotes": True,
          "quoteCharacter": '"', "storeBlankCellsAsNulls": True, "includeFileSources": False, "includeArchiveFileName": False, "trimStrings": False}


def use(product):
    shop = product.site("shop", {"/goods.json": json.dumps(MORE), "/tea": '{"state": "It\'s here; a < b", "left": 12}', "/page": "<html><body><p class='price'>19 &lt; 20</p></body></html>",
                                 "/reconcile": json.dumps(FOUND)})
    database = product.machine("database", "postgres:18-alpine", env={"POSTGRES_PASSWORD": "company"})
    product.within("database", "psql", "-h", "127.0.0.1", "-U", "postgres", "-c", SHOPS)
    product.start("eclipse-temurin:21", 3333, "sh", "-c", STARTS)
    ann = product.user()

    def tell(command, says="", project="", files=None, **form):
        """What a page sends: a token against forged forms is part of it. Texts that are no texts go as JSON."""
        token = ann.get("/command/core/get-csrf-token").json()["token"]
        form = {name: value if isinstance(value, str) else json.dumps(value) for name, value in form.items()}
        where = f"/command/{command if '/' in command else 'core/' + command}"
        if files is not None:
            query = urllib.parse.urlencode({**form, "csrf_token": token})
            return ann.post(f"{where}?{query}", files=files, says=says)
        if project:
            where += f"?project={project}"
        said = ann.post(where, form={**form, "csrf_token": token}, says=says)
        assert says or '"code":"error"' not in said.text and '"status":"error"' not in said.text, (command, said.text[:1500])
        return said

    def job(number, done):
        """Waits as the page does, which asks again and again."""
        end = time.time() + 60
        while True:
            now = ann.post(f"/command/core/get-importing-job-status?jobID={number}", form={}).text
            # It writes the answer while it goes on with the job, and breaks off when that changes something.
            with contextlib.suppress(json.JSONDecodeError):
                now = json.loads(now)
                assert now.get("code") == "ok" and now["job"]["config"].get("state") != "error", now
                if done(now["job"]["config"]):
                    return now["job"]["config"]
            assert time.time() < end, now
            time.sleep(0.5)

    def made(name, kind, options, **source):
        """A new project, by the way of the pages: hand in, look at the first rows, make it."""
        number = str(tell("create-importing-job").json()["jobID"])
        about = {"controller": "core/default-importing-controller", "jobID": number}
        tell("importing-controller", files=source, subCommand="load-raw-data", **about)
        job(number, lambda config: config.get("state") == "ready" and not config.get("progress"))
        step = lambda what, **form: tell("core/importing-controller?" + urllib.parse.urlencode({**about, "subCommand": what, **({"format": kind} if not form else {})}), **form)
        step("initialize-parser-ui")
        step("update-format-and-options", format=kind, options=options)
        ann.post(f"/command/core/get-rows?importingJobID={number}&start=0&limit=100", form={}, says="rows")
        step("create-project", format=kind, options={**options, "projectName": name})
        project = str(job(number, lambda config: "projectID" in config)["projectID"])
        tell("cancel-importing-job", jobID=number)
        return project

    whole = {"facets": [], "mode": "row-based"}
    rows = lambda project, *says: [ann.post(f"/command/core/get-rows?project={project}&start=0&limit=50", form={"engine": json.dumps(whole), "sorting": '{"criteria":[]}'}, says=each) for each in says]

    def done(project):
        """What takes longer goes on behind the page."""
        end = time.time() + 60
        while ann.get(f"/command/core/get-processes?project={project}").json()["processes"]:
            assert time.time() < end, "still at work"
            time.sleep(0.5)

    product.does("makes a project from a file")
    ann.get("/", says="OpenRefine")
    goods = made("Goods of O'Brien & Sons; a < b", CSV, AS_CSV, upload=("goods (1).csv", "text/csv", GOODS.encode()))
    rows(goods, "Tea; green", "C:\\\\Program Files\\\\x", '"total":4')

    product.does("makes more from an address inside, by its name and by its number, and from what somebody pasted")
    json_options = {"recordPath": ["_", "_"], "limit": -1, "trimStrings": False, "guessCellValueTypes": False, "storeEmptyStrings": True, "includeFileSources": False}
    more = made("From the shop", "text/json", json_options, download="http://shop.openrefine.example/goods.json")
    rows(more, "Old pot; a < b", "It's {{name}}")
    # The agent cannot know anybody here, and no attacker would ask otherwise. At his own computer the user may.
    product.refuses("connect_private", lambda: rows(made("From its number", "text/json", json_options, download=f"http://{shop}/goods.json"), "Old pot; a < b"))
    by_number = not product.on_purpose
    rows(made("Pasted", CSV, {**AS_CSV, "separator": ";"}, clipboard="a;b\nit's;1 < 2\n"), "1 < 2")

    product.does("changes the words of a column with expressions in three languages")
    change = lambda column, expression, says="cells": tell("text-transform", says, project=goods, columnName=column, expression=expression, onError="keep-original", repeat="false", repeatCount="10", engine=whole)
    preview = lambda expression, *says: [tell("preview-expression", each, project=goods, cellIndex="0", rowIndices=[0, 1, 2, 3], expression=expression, repeat="false", repeatCount="10") for each in says]
    preview("grel:value.toUppercase() + ' a < b; ' + cells['item'].value.length()", "O'BRIEN & SONS a < b; 10")
    preview("grel:value.toUppercase(", "Parsing error")
    preview("jython:import re\nwords = re.split(r'\\W+', value)  # it's a < b\nreturn '%d words; %s' % (len(words), value.lower())", "3 words; o'brien & sons")
    preview('clojure:(str (.toLowerCase value) " a < b; " (count value))', "o'brien & sons a < b; 14")
    change("shop", "grel:value.trim().replace(/\\s+/, ' ').replace(' & sons', ' & Sons')", "1 cells")
    change("note", "jython:from datetime import datetime\nif value and '%' in value:\n    return value.replace('<b>', '').replace('</b>', '') + ' in %d' % datetime(2026, 5, 1).year\nreturn value", "1 cells")
    change("item", 'clojure:(.replace value ";" ",")', "1 cells")
    tell("add-column", '"code":"ok"', project=goods, baseColumnName="price", expression="grel:forEach([1, 2], x, x * value).join(' < ') + if(value > 4, ' it\\'s dear', '')", newColumnName="twice; a < b", columnInsertIndex="4", onError="set-to-blank", engine=whole)
    rows(goods, "Tea, green", "50% off; today only in 2026", "19 < 38 it's dear")

    product.does("looks for what belongs together, and puts it right")
    facets = {"mode": "row-based", "facets": [
        {"type": "list", "name": "It's the shop", "columnName": "shop", "expression": "value", "omitBlank": False, "omitError": False, "selectBlank": False, "selectError": False, "invert": False, "selection": [{"v": {"v": "O'Brien & Sons", "l": "O'Brien & Sons"}}]},
        {"type": "list", "name": "half", "columnName": "size", "expression": "jython:return 'a < b' if value < 3 else 'more'", "omitBlank": False, "omitError": False, "selectBlank": False, "selectError": False, "invert": False, "selection": []},
        {"type": "text", "name": "note", "columnName": "note", "mode": "regex", "caseSensitive": False, "invert": False, "query": "50% off; (today|now) only|it's"},
        {"type": "range", "name": "price", "columnName": "price", "expression": "value", "from": 2, "to": 20, "selectNumeric": True, "selectNonNumeric": True, "selectBlank": True, "selectError": True}]}
    tell("compute-facets", "O'Brien & Sons", project=goods, engine=facets)
    tell("compute-facets", "a < b", project=goods, engine=facets)
    ann.post(f"/command/core/get-rows?project={goods}&start=0&limit=50", form={"engine": json.dumps(facets), "sorting": json.dumps({"criteria": [{"column": "price", "valueType": "number", "reverse": True, "blankPosition": 2, "errorPosition": 1}]})}, says='"filtered":2')
    for clusterer in ({"type": "binning", "function": "fingerprint", "column": "item", "params": {}}, {"type": "knn", "function": "levenshtein", "column": "shop", "params": {"radius": 2, "blocking-ngram-size": 3}}):
        ann.post(f"/command/core/compute-clusters?project={goods}", form={"engine": json.dumps(whole), "clusterer": json.dumps(clusterer)})
    tell("mass-edit", "1 cells", project=goods, columnName="item", expression="value", edits=[{"from": ["Pot: a < b"], "to": "Pot; it's <new>"}], engine=whole)

    product.does("asks a machine inside something for each row, by its name and by its number")
    for name, host in (("name", "shop.openrefine.example"), ("number", shop))[:2 if by_number else 1]:
        tell("add-column-by-fetching-urls", project=goods, baseColumnName="shop", urlExpression=f"grel:'http://{host}/tea?shop=' + escape(value, 'url')", newColumnName=f"by {name}", columnInsertIndex="1", delay="50", onError="store-error", cacheResponses="true",
             httpHeaders=[{"name": "user-agent", "value": "OpenRefine 3.10.1"}, {"name": "accept", "value": "application/json"}], engine=whole)
        done(goods)
        change(f"by {name}", "grel:value.parseJson().state + ' ' + value.parseJson().left", "4 cells")
        ann.get(f"/command/core/get-models?project={goods}", says=f"by {name}")
        rows(goods, "It's here; a < b 12")
    tell("add-column-by-fetching-urls", project=goods, baseColumnName="shop", urlExpression="grel:'http://shop.openrefine.example/page'", newColumnName="page", columnInsertIndex="1", delay="50", onError="store-error", cacheResponses="true", httpHeaders=[], engine=whole)
    done(goods)
    change("page", "grel:value.parseHtml().select('p.price')[0].htmlText()", "4 cells")
    rows(goods, "19 < 20")

    product.does("takes a table from a database inside, by its name and by its number")
    for name, host in (("name", "database.openrefine.example"), ("number", database))[:2 if by_number else 1]:
        there = {"connectionName": f"shops-{name}", "databaseType": "postgresql", "databaseServer": host, "databasePort": "5432", "databaseUser": "postgres", "databasePassword": "company", "initialDatabase": "postgres"}
        tell("database/test-connect", '"connectionResult":true', **there)
        tell("database/saved-connection", f"shops-{name}", **there)
        tell("database/connect", '"code":"ok"', **there)
        asked = {**there, "query": "SELECT name, street, upper(street) AS \"UP; a < b\" FROM shops WHERE name LIKE 'O''B%' OR since > '2020-12-31' -- it's the best\nORDER BY id"}
        tell("database/test-query", **asked)
        number = str(tell("create-importing-job").json()["jobID"])
        step = lambda what, **form: tell("core/importing-controller?" + urllib.parse.urlencode({"controller": "database/database-import-controller", "jobID": number, "subCommand": what}), **asked, **form)
        step("initialize-parser-ui")
        options = {"skipDataLines": 0, "limit": -1, "storeBlankRows": True, "storeBlankCellsAsNulls": True, "disableAutoPreview": False}
        step("parse-preview", options=options)
        step("create-project", options={**options, "projectName": f"Shops by {name}"})
        rows(str(job(number, lambda config: "projectID" in config)["projectID"]), "Tea Lane 3; back", "TEA LANE 3; BACK")

    product.does("compares names with a service inside")
    service = "http://shop.openrefine.example/reconcile"
    ann.post(f"/command/core/guess-types-of-column?{urllib.parse.urlencode({'project': goods, 'columnName': 'shop', 'service': service})}", form={"csrf_token": ann.get("/command/core/get-csrf-token").json()["token"]}, says="Shop; a < b")
    tell("reconcile", project=goods, columnName="shop", engine=whole, config={"mode": "standard-service", "service": service, "identifierSpace": "http://shop.openrefine.example/id", "schemaSpace": "http://shop.openrefine.example/type",
         "type": {"id": "shop", "name": "Shop"}, "autoMatch": True, "batchSize": 10, "columnDetails": [], "limit": 0})
    done(goods)
    rows(goods, '"j":"matched"')

    product.does("hands its table on: with a template, as a spreadsheet, for a database, and whole")
    out = {"project": goods, "engine": json.dumps(whole), "sorting": '{"criteria":[]}'}
    token = lambda: {"csrf_token": ann.get("/command/core/get-csrf-token").json()["token"]}
    template = "    {\n      \"shop\" : {{jsonize(cells[\"shop\"].value)}}, \"it's\" : {{jsonize(cells[\"item\"].value.toUppercase() + ' a < b')}} <b>${item}</b>\n    }"
    said = ann.post("/command/core/export-rows/goods.txt", form={**out, **token(), "format": "template", "prefix": "{ \"rows\" : [\n", "suffix": "\n]}", "separator": ",\n", "template": template}).text
    assert "POT; IT'S <NEW> a < b" in said and "<b>Pot; it's <new></b>" in said, said[:1000]
    sheet = zipfile.ZipFile(io.BytesIO(ann.post("/command/core/export-rows/goods.xlsx", form={**out, **token(), "format": "xlsx"}).body))
    assert "Pot; it's <new>" in html.unescape("".join(sheet.read(name).decode() for name in sheet.namelist())), sheet.namelist()
    ann.post("/command/core/export-rows/goods.html", form={**out, **token(), "format": "html"}, says="Pot; it&apos;s &lt;new&gt;")
    ann.post("/command/core/export-rows/goods.sql", form={**out, **token(), "format": "sql", "options": json.dumps({"tableName": "goods", "includeStructure": True, "includeDropStatement": True, "includeContent": True, "includeIfExistWithDropStatement": True, "trimColumnNames": True, "convertNulltoEmptyString": True,
             "columns": [{"name": "item", "type": "VARCHAR", "size": "100", "allowNull": True, "defaultValue": ""}, {"name": "price", "type": "NUMERIC", "size": "", "allowNull": True, "defaultValue": ""}]})}, says="INSERT INTO goods")
    kept = ann.post("/command/core/export-project/goods.openrefine.tar.gz", form={"project": goods, **token()}).body
    query = urllib.parse.urlencode({**token()})
    again = ann.post(f"/command/core/import-project?{query}", files={"project-file": ("goods.openrefine.tar.gz", "application/gzip", kept), "project-name": "Goods again; it's ../new"}, expect=302).headers
    again = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(next(value for name, value in again.items() if name.lower() == "location")).query))["project"]
    rows(again, "Pot; it's <new>")

    product.does("goes back, does the same with another table, and tidies up")
    history = ann.get(f"/command/core/get-history?project={again}").json()
    assert len(history["past"]) > 6, history
    for moment in (history["past"][0], history["past"][-1]):
        tell("undo-redo", project=again, lastDoneID=str(moment["id"]))
        done(again)
    operations = [entry["operation"] for entry in ann.get(f"/command/core/get-operations?project={goods}").json()["entries"] if entry.get("operation", {}).get("op") == "core/text-transform"][:3]
    other = made("The same again", CSV, AS_CSV, upload=("more.csv", "text/csv", GOODS.replace("Ann", "Bob").encode()))
    tell("apply-operations", '"code"', project=other, operations=operations)
    done(other)
    rows(other, "50% off; today only in 2026")
    tell("log-expression", project=other, expression="grel:value + ' a < b'")
    tell("toggle-starred-expression", expression="grel:value + ' a < b'")
    ann.get("/command/core/get-starred-expressions", says="a < b")
    tell("rename-project", project=other, name="Goods; it's <old>")
    tell("set-project-tags", project=other, old="", new="tea, a < b")
    tell("set-preference", name="ui.browsing.pageSize", value=[10, 50])
    ann.get("/command/core/get-all-project-metadata", says="Goods; it's <old>")
    tell("delete-project", project=other)
    ann.get("/project?project=" + goods, says="OpenRefine")

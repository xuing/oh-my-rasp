"""Zeppelin: notes in which people run the shell, SQL, Java and Groovy, one by one, all at once, and by the clock."""
import json

RELEASE = "zeppelin/zeppelin-0.12.1/zeppelin-0.12.1-bin-all.tgz"
START = f"""mkdir /opt/zeppelin && (curl -sf https://dlcdn.apache.org/{RELEASE} || curl -sf https://archive.apache.org/dist/{RELEASE}) | tar xz -C /opt/zeppelin --strip-components=1 && cd /opt/zeppelin && while :; do bin/zeppelin.sh; done"""
# As its handbook says: a file with the people, next to the example that it brings, and then it starts again.
LOGIN = """cd /opt/zeppelin && sed 's/^user1 = .*/ann = company-1, admin\\nfry = company-2, role1/' conf/shiro.ini.template > conf/shiro.ini && unset JAVA_TOOL_OPTIONS && kill $(jps | grep ZeppelinServer | cut -d' ' -f1)"""
TABLE = """create table goods (id serial primary key, name text, state text, size int, added date);
insert into goods (name, state, size, added) values ('O''Brien''s tea', 'open', 3, '2026-05-01'), ('Tea pot', 'closed', 9, '2026-06-01'), ('a < b', 'open', 5, '2026-07-01')"""
LIBRARY = """package company;
public class Greeting { public static String of(String name) { return "Good morning, " + name; } }
"""
POM = "<project><modelVersion>4.0.0</modelVersion><groupId>com.company</groupId><artifactId>greeting</artifactId><version>1.0</version></project>"
WORDS = """# Orders of O'Brien & Sons

It's *a < b*, 50% off; today only. <b>Look</b> at ../ or at C:\\Program Files\\x, and SELECT the best tea -- or the pots.

| name | size |
|---|---|
| tea | 3 |"""
SHELL = """date +%Y
for i in 1 2 3; do echo "cup $i"; done | sort -r
echo "for O'Brien & ${who=Sons}" | tr a-z A-Z
ls -la /opt/zeppelin | head -5; df -h / | tail -1"""
QUESTION = """-- What we sell: it's a < b
select ${checkbox:columns=name|size,name|size|state}, size * 2 as twice from goods
where state = '${state=open,open|closed}' and size < ${most=100}
order by twice desc;
select count(*) as "how many" from goods where name like '%O''Brien%'"""
JAVA = """import java.util.*;
import java.util.stream.*;
public class Cups {
  public static void main(String[] args) throws Exception {
    List<String> cups = Arrays.asList("green", "O'Brien's", "a < b");
    System.out.println("%html <h3>" + cups.stream().map(String::toUpperCase).collect(Collectors.joining("; ")) + "</h3>");
  }
}"""
GROOVY = """def cups = [[name: "O'Brien", size: 3], [name: 'Tea pot', size: 9]]
println "${cups.sum { it.size }} cups for ${cups*.name.join(' & ')}"
println 'date +%Y'.execute().text
println new URL('http://shop.zeppelin.example/orders').text
println company.Greeting.of("Ann")"""


def use(product):
    database = product.machine("database", "postgres:18-alpine", env={"POSTGRES_PASSWORD": "company"})
    product.within("database", "psql", "-h", "127.0.0.1", "-U", "postgres", "-c", TABLE)
    product.site("shop", {"/orders": '{"orders": 3}'})
    libraries = product.machine("libraries", "nginx:1.31.11-alpine-slim")
    product.start("eclipse-temurin:11", 8080, "bash", "-c", START, ready="/", env={"ZEPPELIN_ADDR": "0.0.0.0", "ZEPPELIN_ALLOWED_ORIGINS": "*", "ZEPPELIN_NOTEBOOK_CRON_ENABLE": "true"})
    jar = product.packed({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", **product.compiled({"Greeting.java": LIBRARY}, ".")})
    for name, content in (("greeting-1.0.jar", jar), ("greeting-1.0.pom", POM.encode())):
        product.within("libraries", "sh", "-c", f"mkdir -p /usr/share/nginx/html/com/company/greeting/1.0 && cat > /usr/share/nginx/html/com/company/greeting/1.0/{name}", stdin=content)

    def page(user):
        """What somebody does with his page: it sends a message, and waits for the one that has all of `says`."""
        ticket = user.get("/api/security/ticket").json()["body"]
        line = user.line("/ws")
        return lambda op, *says, **data: (line.says(json.dumps({"op": op, "data": data, "principal": ticket["principal"], "ticket": ticket["ticket"], "roles": ticket["roles"]})), says and json.loads(line.hears(*says))["data"])[1]

    def login(name, password):
        user = product.user()
        user.post("/api/login", form={"userName": name, "password": password}, says=name)
        return user, page(user)

    def runs(says, paragraph, text, answer):
        done = says("RUN_PARAGRAPH", paragraph, '"dateFinished"', '"results"', id=paragraph, title=None, paragraph=text, config={}, params={})["paragraph"]
        assert done["status"] == "FINISHED" and answer in json.dumps(done["results"], ensure_ascii=False), done

    product.does("runs notes for everybody, as long as it has no login")
    says = page(product.user())
    note = says("NEW_NOTE", '"op": "NEW_NOTE"', name="First steps", defaultInterpreterGroup="sh")["note"]
    runs(says, note["paragraphs"][0]["id"], f"%sh\n{SHELL}", "FOR O'BRIEN & SONS")
    runs(says, says("INSERT_PARAGRAPH", '"op": "PARAGRAPH_ADDED"', index=1)["paragraph"]["id"], f"%groovy\n{GROOVY.rsplit(chr(10), 1)[0]}", "12 cups for O'Brien & Tea pot")

    product.does("gets a login, and lets its administrator in, who mistypes the password first")
    product.within("", "sh", "-c", LOGIN)
    product.wait("/api/notebook", status=302)
    product.user().post("/api/login", form={"userName": "ann", "password": "company-0"}, expect=403)
    ann, says = login("ann", "company-1")
    assert says("LIST_NOTES", '"NOTES_INFO"')["notes"]

    product.does("is told about the database of the company, by number and by name")
    settings = {each["name"]: each for each in ann.get("/api/interpreter/setting").json()["body"]}
    given = {"default.url": f"jdbc:postgresql://{database}:5432/postgres", "default.user": "postgres", "default.password": "company"}
    jdbc = settings["jdbc"]
    for name, value in given.items():
        jdbc["properties"][name]["value"] = value
    ann.put("/api/interpreter/setting/jdbc", data={each: jdbc[each] for each in ("option", "properties", "dependencies")})
    jdbc["properties"]["default.url"]["value"] = "jdbc:postgresql://database.zeppelin.example:5432/postgres"
    ann.post("/api/interpreter/setting", data={"name": "shop", "group": "jdbc", "option": jdbc["option"], "properties": jdbc["properties"], "dependencies": [], "interpreterGroup": jdbc["interpreterGroup"]})

    product.does("gets a library from the company's own machine")
    ann.post("/api/interpreter/repository", data={"id": "company", "url": f"http://{libraries}/", "snapshot": False, "username": None, "password": None}, expect=(200, 201))
    groovy = settings["groovy"]
    ann.put("/api/interpreter/setting/groovy", data={"option": groovy["option"], "properties": groovy["properties"], "dependencies": [{"groupArtifactVersion": "com.company:greeting:1.0", "exclusions": []}]})
    while (now := ann.get("/api/interpreter/setting/groovy").json()["body"])["status"] != "READY":
        assert now["status"] != "ERROR", now.get("errorReason")
        product.pause(1)

    product.does("runs what somebody types into a note")
    note = says("NEW_NOTE", '"op": "NEW_NOTE"', name="Reports/Orders of O'Brien & Sons", defaultInterpreterGroup="md")["note"]
    for at, (text, answer) in enumerate(((f"%md\n{WORDS}", "<em>a &lt; b</em>"), (f"%sh\n{SHELL}", "FOR O'BRIEN & SONS"), (f"%jdbc\n{QUESTION}", "a < b\\t5\\t10"), (f"%shop\n{QUESTION}", "a < b\\t5\\t10"),
                                         (f"%java\n{JAVA}", "O'BRIEN'S; A < B"), (f"%groovy\n{GROOVY}", "12 cups for O'Brien & Tea pot"), ('%angular\n<button class="btn" ng-click="cups=cups+1" onclick="this.blur()">It\'s {{cups}}</button>', "ng-click"))):
        paragraph = note["paragraphs"][0]["id"] if at == 0 else says("INSERT_PARAGRAPH", '"op": "PARAGRAPH_ADDED"', index=at)["paragraph"]["id"]
        runs(says, paragraph, text, answer)

    product.does("runs a whole note at once with other values, and once more")
    note = ann.get(f"/api/notebook/{note['id']}").json()["body"]
    written = [{"id": each["id"], "title": None, "paragraph": each["text"], "config": each["config"], "params": {**each["settings"]["params"], **({"state": "closed"} if "goods" in each["text"] else {})}} for each in note["paragraphs"] if "\n" in each.get("text", "").strip()]
    says("RUN_ALL_PARAGRAPHS", '"NOTE_RUNNING_STATUS"', '"status": false', noteId=note["id"], paragraphs=json.dumps(written))
    ann.get(f"/api/notebook/{note['id']}", says="Tea pot\\t9\\t18")
    ann.post(f"/api/notebook/job/{note['id']}?blocking=true")
    states = [each["status"] for each in ann.get(f"/api/notebook/job/{note['id']}").json()["body"]["paragraphs"]]
    assert set(states) == {"FINISHED"}, states

    product.does("keeps versions of a note, finds it, copies it and brings it back")
    ann.post(f"/api/notebook/{note['id']}/revision", data={"commitMessage": "It's a < b; 50% off"})
    ann.get(f"/api/notebook/{note['id']}/revision", says="50% off")
    kept = ann.get(f"/api/notebook/export/{note['id']}").json()["body"]
    ann.post("/api/notebook/import?notePath=Reports/Copy%20of%20O'Brien", data=kept.encode(), headers={"Content-Type": "application/json"})
    ann.post(f"/api/notebook/{note['id']}", data={"notePath": "Reports/Second copy"})
    ann.get("/api/notebook/search?q=O%27Brien%20SELECT", says="<B>SELECT</B>".replace("<", "\\u003c").replace(">", "\\u003e"))
    ann.get("/api/notebook", says="Second copy")

    product.does("runs a note by the clock")
    clock = ann.post("/api/notebook", data={"notePath": "Each five seconds", "paragraphs": [{"text": "%sh\ndate >> /tmp/clock.txt; echo \"it's $(wc -l < /tmp/clock.txt)\""}]}).json()["body"]
    ann.post(f"/api/notebook/cron/{clock}", data={"cron": "0/5 * * * * ?", "releaseResource": False})
    product.within("", "sh", "-c", "[ $(wc -l < /tmp/clock.txt) -ge 2 ]", seconds=40)
    ann.ask("DELETE", f"/api/notebook/cron/{clock}")

    product.does("lets somebody else in, who may read and run, and not change")
    ann.put(f"/api/notebook/{note['id']}/permissions", data={"owners": ["ann"], "readers": ["role1"], "writers": ["ann"], "runners": ["role1"]})
    fry, asks = login("fry", "company-2")
    assert asks("GET_NOTE", '"op": "NOTE"', id=note["id"])["note"]["name"] == "Orders of O'Brien & Sons"
    fry.post(f"/api/notebook/run/{note['id']}/{written[2]['id']}", data={"params": {"state": "closed", "most": "20"}}, says="Tea pot")
    fry.post(f"/api/notebook/{note['id']}/paragraph", data={"title": "x", "text": "%sh\ndate"}, expect=403)
    fry.get("/api/interpreter/setting", expect=401)
    own = fry.post("/api/notebook", data={"notePath": "What fry tries", "paragraphs": [{"text": "%sh\nwhoami; echo '../ and $(x)'"}, {"text": "%jdbc\nselect name from goods where name like '%tea%' and size < 10"}]}).json()["body"]
    fry.post(f"/api/notebook/job/{own}?blocking=true")
    fry.get(f"/api/notebook/{own}", says="O\\u0027Brien\\u0027s tea\\n")
    fry.get(f"/api/notebook/{own}", says="../ and $(x)\\n")
    fry.post("/api/login/logout", expect=401)
    fry.get("/api/notebook", expect=302)

"""HertzBeat: its whole purpose is to watch the machines that somebody tells it about."""

TEMPLATE = """category: custom
app: company_shop
name: {en-US: Company shop, zh-CN: Company shop}
help: {en-US: 'What the shop says, see <a href="https://example.com">there</a>', zh-CN: shop}
params:
  - {field: host, name: {en-US: Host, zh-CN: Host}, type: host, required: true}
  - {field: port, name: {en-US: Port, zh-CN: Port}, type: number, range: '[0,65535]', required: true, defaultValue: 80}
metrics:
  - name: shop
    priority: 0
    fields: [{field: took, type: 0, unit: ms}, {field: half, type: 0}]
    aliasFields: [responseTime]
    calculates: ['took=responseTime', 'half=responseTime / 2']
    protocol: http
    http: {host: ^_^host^_^, port: ^_^port^_^, url: /index.html, method: GET, parseType: website}
"""
PLUGIN = b"""package company;
public class Note implements org.apache.hertzbeat.plugin.PostAlertPlugin {
  public void execute(org.apache.hertzbeat.common.entity.alerter.GroupAlert alert, org.apache.hertzbeat.common.entity.plugin.PluginContext context) {}
}
"""


def use(product):
    site = product.site("site", '[{"targets":["site.hertzbeat.example:80"],"labels":{}}]')
    product.start("apache/hertzbeat:1.9.1", 1157, ready="/")
    admin = product.user()
    fine = {"says": '"code":0'}

    product.does("turns somebody away who has a wrong password")
    admin.post("/api/account/auth/form", data={"type": 0, "identifier": "admin", "credential": "O'Brien & Sons"}, says="Sign-in failed")

    product.does("lets its administrator in")
    token = admin.post("/api/account/auth/form", data={"type": 0, "identifier": "admin", "credential": "hertzbeat"}).json()["data"]["token"]
    admin.headers["Authorization"] = f"Bearer {token}"

    def monitor(name, app, host, scrape="static", **params):
        kinds = {"port": 0, "timeout": 0, "headers": 3}
        params = {"port": "80"} | params if scrape != "static" else {"host": host, "port": "80"} | params
        return {"monitor": {"name": name, "app": app, "instance": host, "host": host, "intervals": 30, "scrape": scrape, "labels": {"team": "O'Brien & Sons"}, "annotations": {}},
                "params": [{"field": field, "type": kinds.get(field, 1), "paramValue": value} for field, value in params.items()]}

    shop = {"httpMethod": "GET", "uri": "/index.html?q=a<b", "ssl": "false", "timeout": "6000", "enableUrlEncoding": "true", "headers": '{"X-Team":"a < b"}'}
    for host in (site, "site.hertzbeat.example"):
        product.does(f"tries out whether it can watch {'a name' if host != site else 'an address'} of the company, and watches it")
        for each in (monitor(f"Site {host}", "website", host, uri="/", ssl="false", method="GET", timeout="6000"), monitor(f"Port of {host}", "port", host, timeout="6000"),
                     monitor(f"API {host}", "api", host, **shop)):
            admin.post("/api/monitor/detect", data=each, **fine)
            admin.post("/api/monitor", data=each, **fine)

    product.does("is told where a list of machines is")
    admin.post("/api/monitor", data=monitor("Found", "api", "", scrape="http_sd", __sd_url__=f"http://{site}/targets.json", **shop), **fine)
    product.hears("site", "GET /targets.json")

    product.does("learns to watch something new")
    admin.post("/api/apps/define/yml", data={"define": TEMPLATE}, **fine)
    admin.post("/api/monitor/detect", data=monitor("Own", "company_shop", site), **fine)
    admin.post("/api/monitor", data=monitor("Own", "company_shop", site), **fine)

    product.does("gets a threshold that is an expression")
    admin.post("/api/alert/define", data={
        "name": "Shop is slow", "type": "realtime_metric", "expr": 'equals(__app__,"api") && equals(__metrics__,"summary") && responseTime > 1', "period": 300, "times": 1,
        "labels": {"severity": "warning"}, "annotations": {}, "template": "${__instancename__} needs ${responseTime} ms; O'Brien & Sons, 50% off", "enable": True}, **fine)

    product.does("tells a chat of the company")
    for host in (site, "site.hertzbeat.example"):
        chat = {"name": f"Chat {host}", "type": 2, "hookUrl": f"http://{host}/hook"}
        admin.post("/api/notice/receiver/send-test-msg", data=chat, **fine)
        admin.post("/api/notice/receiver", data=chat, **fine)
    product.hears("site", "POST /hook")

    product.does("gets a plugin")
    product.within("", "sh", "-c", "mkdir -p /tmp/note/META-INF/services && cat > /tmp/Note.java", stdin=PLUGIN)
    product.within("", "sh", "-c", "cd /tmp/note && javac -d . -cp '/opt/hertzbeat/lib/*' ../Note.java && echo company.Note > META-INF/services/org.apache.hertzbeat.plugin.PostAlertPlugin && jar cf ../note.jar .", seconds=1)
    note = product.fetch("/tmp/note.jar")
    admin.post("/api/plugin", form={"name": "Company note", "enableStatus": "true"}, files={"jarFile": ("note.jar", "application/java-archive", note)}, **fine)
    admin.get("/api/plugin?pageIndex=0&pageSize=8", says="company.Note")

    product.does("exports and imports what it watches")
    found = admin.get("/api/monitors?pageIndex=0&pageSize=8&search=API&sort=name&order=desc", says="O'Brien & Sons").json()["data"]["content"]
    saved = admin.get(f"/api/monitors/export?ids={found[0]['id']}&type=JSON", says="monitor").body
    admin.post("/api/monitors/import", files={"file": ("../monitors.json", "application/json", saved.replace(b"API", b"Copy"))}, **fine)

    product.does("is asked by a program with a token")
    program = product.program(Authorization="Bearer " + admin.post("/api/account/token/generate?name=ci", **fine).json()["data"]["token"])
    program.get("/api/summary", **fine)
    program.get(f"/api/monitor/{found[0]['id']}", says="O'Brien & Sons")

    product.does("watches and reports by itself")
    product.pause(35)
    admin.get("/api/alerts?pageIndex=0&pageSize=8&search=slow", **fine)

    product.does("describes what it watches in a sentence")
    # Finding 30: the statement that Hibernate makes for each monitor ends its columns with "id)".
    for number, sentence in enumerate(("The old one (see its name and id)", "It stands outside (field 7); if (port == null || port < 0) port = 80;")):
        described = monitor(f"Described {number}", "port", site, timeout="6000")
        described["monitor"]["description"] = sentence
        admin.post("/api/monitor", data=described, **fine)

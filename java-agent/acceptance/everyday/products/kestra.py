"""Kestra: flows that run scripts, ask other machines and start each other."""
import json
import re
import time
import urllib.parse


SETTINGS = """
datasources:
  postgres:
    url: jdbc:postgresql://database.kestra.example:5432/kestra
    driver-class-name: org.postgresql.Driver
    username: kestra
    password: k3str4
kestra:
  anonymous-usage-report:
    enabled: false
  repository:
    type: postgres
  storage:
    type: local
    local:
      base-path: /app/storage
  queue:
    type: postgres
  tasks:
    tmp-dir:
      path: /tmp/kestra-wd/tmp
  url: http://localhost:8080/
"""
YAML, PLAIN = {"Content-Type": "application/x-yaml"}, {"Content-Type": "text/plain"}
PLUGINS = "io.kestra.plugin:plugin-script-shell:2.1.0 io.kestra.plugin:plugin-jdbc-postgres:4.1.5 io.kestra.plugin:plugin-notifications:1.3.0"



ORDERS = r"""
id: orders
namespace: company.shop
description: "Orders of O'Brien & Sons: a < b, 50% off; today only. ../ is a folder, C:\\Program Files\\x too"
labels:
  owner: "O'Brien & Sons"
inputs:
  - id: name
    type: STRING
    defaults: "O'Brien & Sons"
  - id: size
    type: INT
    defaults: 3
  - id: list
    type: FILE
variables:
  greeting: "Tea for {{ inputs.name }}"
tasks:
  - id: say
    type: io.kestra.plugin.core.log.Log
    message: "{{ render(vars.greeting) | upper }} in {{ now() | date('yyyy') }}: {{ inputs.size > 2 ? 'many' : 'few' }}"
  - id: shell
    type: io.kestra.plugin.scripts.shell.Commands
    taskRunner:
      type: io.kestra.plugin.core.runner.Process
    namespaceFiles:
      enabled: true
    inputFiles:
      list.csv: "{{ inputs.list }}"
    outputFiles:
      - "*.txt"
    env:
      SHOP: "{{ inputs.name }}"
    commands:
      - echo "tea for $SHOP" > tea.txt
      - date +%Y
      - sh scripts/hello.sh "{{ inputs.size }}"
      - wc -l < list.csv
      - |
        echo '::{"outputs":{"count":{{ inputs.size }}}}::'
  - id: script
    type: io.kestra.plugin.scripts.shell.Script
    taskRunner:
      type: io.kestra.plugin.core.runner.Process
    script: |
      # It's the count of {{ outputs.shell.vars.count }}
      for i in 1 2 3; do
        echo "pot $i of {{ outputs.shell.vars.count }}"
      done
      ls -la | head -3 && echo 'done; 50% off'
  - id: ask
    type: io.kestra.plugin.core.http.Request
    uri: "http://shop.kestra.example/orders?name={{ inputs.name | urlencode }}"
  - id: rows
    type: io.kestra.plugin.jdbc.postgresql.Query
    url: jdbc:postgresql://{{ kv('database') }}:5432/kestra
    username: kestra
    password: "{{ kv('secret') }}"
    fetchType: FETCH
    sql: |
      select 'O''Brien' as name, {{ inputs.size }} as size -- it's one of ours
      union all select 'Tea', {{ outputs.shell.vars.count + 2 }} order by name
  - id: each
    type: io.kestra.plugin.core.flow.Loop
    values: "{{ outputs.rows.rows | jq('.[].name') }}"
    tasks:
      - id: one
        type: io.kestra.plugin.scripts.shell.Commands
        taskRunner:
          type: io.kestra.plugin.core.runner.Process
        env:
          ONE: "{{ item.value }}"
        commands:
          - echo "one of $ONE"
outputs:
  - id: status
    type: STRING
    value: "{{ outputs.ask.code }}"
"""
HOOK = """
id: hook
namespace: company.shop
tasks:
  - id: run
    type: io.kestra.plugin.scripts.shell.Commands
    taskRunner:
      type: io.kestra.plugin.core.runner.Process
    env:
      NAME: "{{ trigger.body.name }}"
    commands:
      - echo "$NAME from {{ trigger.parameters.shop[0] }}"
  - id: tell
    type: io.kestra.plugin.notifications.slack.SlackIncomingWebhook
    url: http://%s/hook
    payload: |
      {"text": "It is {{ trigger.body.name }}: a < b"}
triggers:
  - id: from_outside
    type: io.kestra.plugin.core.trigger.Webhook
    key: greencups2026
"""
CLOCK = """
id: clock
namespace: company.shop
tasks:
  - id: run
    type: io.kestra.plugin.scripts.shell.Commands
    taskRunner:
      type: io.kestra.plugin.core.runner.Process
    commands:
      - echo "It is $(date +%Y), planned for {{ trigger.date }}"
  - id: ask
    type: io.kestra.plugin.core.http.Download
    uri: http://shop.kestra.example/orders
triggers:
  - id: often
    type: io.kestra.plugin.core.trigger.Schedule
    withSeconds: true
    cron: "*/10 * * * * *"
"""
CHECK = """
id: check
namespace: company.shop
tasks:
  - id: wait
    type: io.kestra.plugin.core.flow.Pause
    inputs:
      - id: reason
        type: STRING
        defaults: It's fine
  - id: orders
    type: io.kestra.plugin.core.flow.Subflow
    namespace: company.shop
    flowId: hook2
    wait: true
    inputs:
      reason: "{{ outputs.wait.inputs.reason }}"
"""
HOOK2 = """
id: hook2
namespace: company.shop
inputs:
  - id: reason
    type: STRING
tasks:
  - id: run
    type: io.kestra.plugin.scripts.shell.Commands
    taskRunner:
      type: io.kestra.plugin.core.runner.Process
    commands:
      - echo "Because {{ inputs.reason }}"
"""


def use(product):
    product.machine("database", "postgres:18-alpine", env={"POSTGRES_DB": "kestra", "POSTGRES_USER": "kestra", "POSTGRES_PASSWORD": "k3str4"})
    product.within("database", "pg_isready", "-h", "127.0.0.1", "-U", "kestra")
    shop = product.site("shop", {"/orders": '{"status":"ok"}', "/hook": "ok"})
    # The image without plugins, and the ones that this company uses put into it.
    product.start("kestra/kestra:v2.1.2-slim", 8080, "-c", f"/app/kestra plugins install {PLUGINS} && exec /app/kestra server standalone", options=("--user=root", "--entrypoint=sh"),
                  env={"KESTRA_CONFIGURATION": SETTINGS}, ready="/ui/", seconds=400)



    def person():
        """Somebody who opened the page, which gives him the word that each change needs."""
        user = product.user()
        user.headers["X-CSRF-TOKEN"] = re.search(r'csrf-token" content="([^"]+)', user.get("/ui/").text)[1]
        return user

    product.does("chooses the first login, and mistypes it once")
    guest = person()
    guest.get("/api/v1/configs", expect=401)
    guest.post("/api/v1/main/basicAuth", data={"uid": "ann", "username": "ann@company.example", "password": "Green-cups-2026"})
    guest.post("/api/v1/login", data={"username": "ann@company.example", "password": "Green-cups"}, expect=401)
    ann = person()
    ann.post("/api/v1/login", data={"username": "ann@company.example", "password": "Green-cups-2026"})
    ann.get("/api/v1/configs", says="isBasicAuthInitialized")
    api = "/api/v1/main"

    def ended(run, *words, state="SUCCESS", seconds=90):
        """Waits until a flow is through, and looks for these words in what it said."""
        end = time.time() + seconds
        while True:
            now = ann.get(f"{api}/executions/{run}").json()["state"]["current"]
            if now in ("SUCCESS", "WARNING", "FAILED", "KILLED", "PAUSED"):
                logs = " | ".join(f"{line.get('taskId')}: {line.get('message')}" for line in ann.get(f"{api}/logs/{run}").json())
                assert now == state and all(word in logs for word in words), (now, logs[-3000:])
                return run
            assert time.time() < end, now
            time.sleep(1)

    def writes(*flows):
        for flow in flows:
            ann.post(f"{api}/flows/validate", data=flow.encode(), headers=YAML, says='"errors":[]')
            ann.post(f"{api}/flows", data=flow.encode(), headers=YAML)

    def starts(flow, **inputs):
        return ann.ask("POST", f"{api}/executions/company.shop/{flow}", files=inputs).json()["id"]

    product.does("keeps values and files for the flows")
    for key, value in {"database": "database.kestra.example", "secret": "k3str4", "note": "O'Brien & Sons: a < b, 50% off ${name}"}.items():
        ann.put(f"{api}/namespaces/company.shop/kv/{key}", data=json.dumps(value).encode(), headers=PLAIN)
    ann.get(f"{api}/namespaces/company.shop/kv/note", says="50% off ${name}")
    hello = b"#!/bin/sh\n# It's ours\necho \"hello $1 of $SHOP\"\n"
    ann.post(f"{api}/namespaces/company.shop/files?path=" + urllib.parse.quote("/scripts/hello.sh"), files={"fileContent": ("hello.sh", "text/plain", hello)})
    ann.get(f"{api}/namespaces/company.shop/files/directory?path=/scripts", says="hello.sh")

    # Finding 113: once the agent refused the shell script, because it has a line that begins like one of the file above.
    product.does("writes a flow with scripts, a request and a query, runs it, and reads what it said")
    writes(ORDERS)
    listed = ("Q3_(final)&notes.csv", "text/csv", b"name;size\nTea;3\n")
    one = ended(starts("orders", name="O'Brien; a < b $(x)", size="4", list=listed), "TEA FOR O'BRIEN; A < B $(X) in 20", "many", "hello 4 of O'Brien; a < b $(x)", "pot 3 of 4", "done; 50% off")
    each = next(task for task in ann.get(f"{api}/executions/{one}").json()["taskRunList"] if task["taskId"] == "each")
    ann.get(f"{api}/outputs/tasks/{one}/{each['id']}", says='"SUCCESS":2')
    ann.get(f"{api}/outputs/executions/{one}", says='"status":"200"')
    ann.get(f"{api}/logs/{one}/download", says="pot 3 of 4")

    product.does("tries expressions on what a flow left, and searches")
    ann.post(f"{api}/executions/{one}/actions/eval", data=b"{{ outputs.shell.vars.count }} of {{ inputs.name | upper }}: {{ 'a < b' | slugify }}", headers=PLAIN, says="4 of O'BRIEN; A < B $(X): a-b")
    ann.get(f"{api}/flows/search?q=" + urllib.parse.quote("O'Brien; 50%"))
    ann.get(f"{api}/flows/source?q=" + urllib.parse.quote("order by name"), says="orders")

    product.does("starts a flow from outside with a webhook, which tells the others")
    writes(HOOK % shop)
    shopper = product.program()
    said = shopper.post(f"{api}/executions/webhook/company.shop/hook/greencups2026?shop=O'Brien", data={"name": "Tea; it's a < b"})
    ended(said.json()["id"], "Tea; it's a < b from O'Brien", "code=200")
    product.hears("shop", "POST /hook")

    product.does("lets a flow run by the clock")
    writes(CLOCK)
    end = time.time() + 60
    while '"SUCCESS"' not in (runs := ann.get(f"{api}/executions/search?" + urllib.parse.urlencode({"filters[flowId][EQUALS]": "clock"})).text):
        assert time.time() < end, runs[:900]
        time.sleep(2)

    product.does("waits for somebody's answer, and calls another flow")
    writes(HOOK2, CHECK)
    run = ended(starts("check"), state="PAUSED")
    ann.ask("POST", f"{api}/executions/{run}/actions/resume", files={"reason": "It's fine & done; 50% off"})
    ended(run)
    ann.get(f"{api}/logs/search?" + urllib.parse.urlencode({"filters[q][EQUALS]": "Because It's fine"}), says="Because It's fine & done; 50% off")

    product.does("takes the flows away and brings them back, and lets a program start one")
    packed = ann.get(f"{api}/flows/export/by-query?" + urllib.parse.urlencode({"filters[namespace][EQUALS]": "company.shop"}))
    ann.ask("DELETE", f"{api}/flows/company.shop/hook2")
    ann.ask("POST", f"{api}/flows/import", files={"fileUpload": ("flows.zip", "application/zip", packed.body)})
    program = product.program("ann@company.example:Green-cups-2026")
    ended(program.ask("POST", f"{api}/executions/company.shop/hook2", files={"reason": "It's again"}).json()["id"], "Because It's again")
    program.get(f"{api}/executions/export/by-query/csv", says="hook2")
    ann.post("/api/v1/logout")

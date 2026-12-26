"""Rundeck: jobs that run commands and scripts, here and on another machine."""
import time
import urllib.parse

ORDER, THERE, OFTEN = (f"11111111-2222-4333-8444-{digit * 12}" for digit in "567")
JSON, YAML = {"Accept": "application/json"}, {"Content-Type": "application/yaml", "Accept": "application/json"}
NODES = """
shop1:
  nodename: shop1
  description: It's O'Brien's machine; a < b
  hostname: %s:2222
  username: ann
  tags: shop,tea
  osFamily: unix
  ssh-authentication: password
  ssh-password-storage-path: keys/company/shop1
"""
ORDERS = r"""
- name: orders
  uuid: 11111111-2222-4333-8444-555555555555
  group: tea/daily
  description: |-
    Orders of O'Brien & Sons: a < b, 50% off; today only

    ../ is a folder, C:\Program Files\x too. See **the list**
  loglevel: INFO
  options:
    - name: who
      label: Who's asking
      value: O'Brien & Sons
      required: true
    - name: size
      enforced: true
      values: ['3', '9']
      value: '3'
    - name: kind
      valuesUrl: http://shop.rundeck.example/kinds
      value: green
  sequence:
    keepgoing: false
    strategy: node-first
    commands:
      - description: Say who it's for
        exec: echo "tea of kind ${option.kind}"; date +%Y
      - exec: echo tea for ${option.who}
      - description: Count
        script: |-
          #!/bin/bash
          # It's @option.size@ for "$RD_OPTION_WHO"
          cd /tmp && ls -la | head -2
          for i in 1 2 3; do
            echo "pot $i of @option.size@ for $RD_OPTION_WHO ($1)"
          done
          echo "$(date +%Y)-tea" > tea.txt && cat tea.txt | sort | uniq -c
        args: --size ${option.size}
      - scripturl: http://shop.rundeck.example/hello.sh
  notification:
    onsuccess:
      format: json
      httpMethod: post
      urls: http://shop.rundeck.example/hook?job=${job.name}&status=${execution.status}
"""
REMOTE = """
- name: remote
  uuid: 11111111-2222-4333-8444-666666666666
  description: On O'Brien's machine
  nodefilters:
    dispatch: {threadcount: 1, keepgoing: true}
    filter: 'tags: shop'
  sequence:
    commands:
      - exec: echo "here is ${node.name}"; whoami; ls -la / | head -3
      - script: |-
          #!/bin/sh
          # It's a script; it runs there
          echo "there: $(whoami) & $1" && uname -s
        args: "${node.hostname}"
"""
CLOCK = """
- name: clock
  uuid: 11111111-2222-4333-8444-777777777777
  description: Each ten seconds
  scheduleEnabled: true
  schedule:
    time: {hour: '*', minute: '*', seconds: '*/10'}
    month: '*'
    weekday: {day: '*'}
    year: '*'
  sequence:
    commands:
      - exec: echo "it is $(date +%Y)" | tee /tmp/clock.txt
"""
HELLO = """#!/bin/sh
echo "hello from the shop, $1 & $2"
"""
CUPS = """#!/bin/bash
# It's the server's own; a < b
for i in 1 2; do echo "cup $i of $1"; done
date +%Y | tee /tmp/year.txt
"""
POLICY = """
description: What O'Brien's people may do
context:
  project: shop
for:
  job:
    - allow: [read, view, run]
  node:
    - allow: [read, run]
  resource:
    - allow: [read]
by:
  group: user
---
description: They see the project
context:
  application: rundeck
for:
  project:
    - match: {name: shop}
      allow: [read]
by:
  group: user
"""


def use(product):
    shop = product.site("shop", {"/kinds": '["green", "black"]', "/hello.sh": HELLO, "/hook": "ok"})
    remote = product.machine("remote", "linuxserver/openssh-server:10.3_p1-r2-ls248", env={"PASSWORD_ACCESS": "true", "USER_NAME": "ann", "USER_PASSWORD": "green-cups-1", "SUDO_ACCESS": "false"})
    product.start("rundeck/rundeck:6.4.1", 4440, ready="/api/61/system/info", status=403, env={"RUNDECK_GRAILS_URL": "http://rundeck.example:4440"})
    api = "/api/61"

    def login(name, password, to="/menu/home"):
        user = product.user(**JSON)
        user.get("/user/login")
        said = user.post("/j_security_check", form={"j_username": name, "j_password": password}, expect=302)
        assert said.headers["Location"].endswith(to), said.headers
        return user

    def ended(user, run, *words, seconds=90):
        """Waits until a job is through, and looks for these words in what it said."""
        end = time.time() + seconds
        while not (now := user.get(f"{api}/execution/{run}/output").json())["execCompleted"]:
            assert time.time() < end, now
            time.sleep(1)
        said = "\n".join(line["log"] for line in now["entries"])
        assert now["execState"] == "succeeded" and all(word in said for word in words), (now["execState"], said[-3000:])

    def knows(user, project, what, seconds=90):
        """Waits until a project shows this machine. It looks for machines from time to time."""
        end = time.time() + seconds
        while what not in user.get(f"{api}/project/{project}/resources").text:
            assert time.time() < end
            time.sleep(2)

    product.does("lets its administrator in, who mistypes the password first, and makes a project")
    login("admin", "wrong", "/user/error")
    ann = login("admin", "admin")
    ann.get("/menu/home")
    ann.post(f"{api}/projects", data={"name": "shop", "description": "Tea; it's a < b", "config": {"project.label": "O'Brien & Sons: 50% off ${name}", "resources.source.2.type": "file",
        "resources.source.2.config.file": "/home/rundeck/projects/shop/etc/shop.yaml", "resources.source.2.config.format": "resourceyaml", "resources.source.2.config.writeable": "true",
        "resources.source.2.config.generateFileAutomatically": "true"}})
    ann.put(f"{api}/project/shop/readme.md", data={"contents": "# It's **open**\n\n| a < b | 50% |\n|---|---|\n| `${name}` | ../ |\n\n<b>SELECT</b> the best tea"})
    ann.get("/project/shop/home")

    product.does("keeps a password, and names a machine")
    ann.post(f"{api}/storage/keys/company/shop1", data=b"green-cups-1", headers={"Content-Type": "application/x-rundeck-data-password"})
    ann.get(f"{api}/storage/keys/company", says="keys/company/shop1")
    ann.post(f"{api}/project/shop/source/2/resources", data=(NODES % remote).encode(), headers=YAML, says="O'Brien's machine; a < b")
    knows(ann, "shop", "shop1")
    ann.get(f"{api}/project/shop/resources?filter=" + urllib.parse.quote("tags: shop"), says="shop1")

    product.does("runs a command and a script once, here and there")
    run = ann.post(f"{api}/project/shop/run/command", data={"project": "shop", "exec": "echo open; ls -la / | head -3 && date +%Y", "filter": "osFamily: unix"})
    ended(ann, run.json()["execution"]["id"], "open", "202")
    sent = {"project": "shop", "filter": "tags: shop", "argString": "green 'two words'", "scriptFile": ("hello it's.sh", "application/x-sh", HELLO.encode())}
    ended(ann, ann.ask("POST", f"{api}/project/shop/run/script", files=sent).json()["execution"]["id"], "hello from the shop, green & two words")
    sent = {"project": "shop", "filter": "!tags: shop", "argString": "green", "scriptFile": ("cups.sh", "application/x-sh", CUPS.encode())}
    ended(ann, ann.ask("POST", f"{api}/project/shop/run/script", files=sent).json()["execution"]["id"], "cup 2 of green", "202")
    run = ann.post(f"{api}/project/shop/run/url", form={"project": "shop", "scriptURL": f"http://{shop}/hello.sh", "filter": "tags: shop"})
    ended(ann, run.json()["execution"]["id"], "hello from the shop")

    product.does("writes jobs with options, scripts and a message to another machine, and runs them")
    for job in (ORDERS, REMOTE):
        ann.post(f"{api}/project/shop/jobs/import?dupeOption=update", data=job.encode(), headers=YAML, says='"failed":[]')
    ann.get(f"/project/shop/job/show/{ORDER}")
    ann.get(f"/scheduledExecution/loadRemoteOptionValues?project=shop&option=kind&id={ORDER}&selectedvalue=green", says='"black"')
    run = ann.post(f"{api}/job/{ORDER}/run", data={"options": {"who": "O'Brien; a < b $(x)", "size": "9", "kind": "black"}})
    ended(ann, run.json()["id"], "tea of kind black", "tea for O'Brien; a < b $(x)", "pot 3 of 9 for O'Brien", "-tea", "hello from the shop")
    product.hears("shop", "POST /hook?job=orders&status=succeeded")
    ended(ann, ann.post(f"{api}/job/{THERE}/run", data={}).json()["id"], "here is shop1", "there: ann &")

    product.does("lets a job run by the clock")
    ann.post(f"{api}/project/shop/jobs/import", data=CLOCK.encode(), headers=YAML, says='"failed":[]')
    end = time.time() + 60
    while "succeeded" not in (runs := ann.get(f"{api}/job/{OFTEN}/executions").text):
        assert time.time() < end, runs[:600]
        time.sleep(2)

    product.does("lets another machine start a job with a webhook")
    ann.post(f"{api}/project/shop/webhook", data={"project": "shop", "name": "orders", "user": "admin", "roles": "admin", "eventPlugin": "webhook-run-job", "enabled": True,
        "config": {"jobId": ORDER, "argString": "-who ${data.name} -size 3"}}, says="Saved webhook")
    word = ann.get(f"{api}/project/shop/webhooks").json()[0]["authToken"]
    said = product.program().post(f"{api}/webhook/{word}#orders", data={"name": "Fry's tea; a < b"})
    ended(ann, said.json()["executionId"], "pot 3 of 3 for Fry's")

    product.does("lets an ordinary user see and run the jobs, and nothing else")
    ann.post(f"{api}/system/acl/shop.aclpolicy", data={"contents": POLICY})
    fry = login("user", "user")
    fry.get(f"{api}/project/shop/jobs", says="tea/daily")
    ended(fry, fry.post(f"{api}/job/{ORDER}/run", data={"options": {"who": "Fry & Co", "size": "3"}}).json()["id"], "tea for Fry & Co")
    fry.post(f"{api}/project/shop/run/command", data={"project": "shop", "exec": "date"}, expect=403)

    product.does("takes the project away and brings it back, and lets a program run a job")
    token = ann.post(f"{api}/tokens/admin", data={"user": "admin", "roles": ["admin"], "duration": "1d", "name": "it's ours"}).json()["token"]
    program = product.program(X_Rundeck_Auth_Token=token, **JSON)
    asks = program.ask

    def again(method, path, **more):
        """Without a cookie its SessionIdChangeFilter finds no session now and then, when many people come at the same time. That is so without the agent, too."""
        try:
            return asks(method, path, **more)
        except Exception as no:  # noqa: BLE001 (this file does not know the harness)
            if "answered 500" not in str(no):
                raise
            return asks(method, path, **more)

    program.ask = again
    packed = program.get(f"{api}/project/shop/export?exportAll=true").body
    program.post(f"{api}/projects", data={"name": "shop2", "config": {}})
    program.ask("PUT", f"{api}/project/shop2/import?jobUuidOption=remove&importConfig=true&importExecutions=true", data=packed, headers={"Content-Type": "application/zip"}, says='"successful":true')
    names = {job["name"] for job in program.get(f"{api}/project/shop2/jobs").json()}
    assert names == {"orders", "remote", "clock"}, names
    ended(program, program.post(f"{api}/job/{ORDER}/run", data={"argString": "-who \"Ann & Co\" -size 3"}).json()["id"], "tea for Ann & Co")
    program.ask("DELETE", f"{api}/project/shop2")
    ann.get("/user/logout", expect=302)

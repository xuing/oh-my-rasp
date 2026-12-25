"""DolphinScheduler: somebody draws what has to be done, in the shell, in a database and on other machines, and when."""
import json

CLEAN_UP = """#!/bin/bash
echo "clean up for ${who}, $(date +%Y) and `uname`"
df -h | grep -v tmpfs; echo "today: $[yyyy-MM-dd]"
cat greeting.txt || true
echo '${setValue(state=done)}'
"""
FINE = '"code":0'


def login(product, name, password):
    user = product.user()
    user.headers["sessionId"] = user.post("/dolphinscheduler/login", form={"userName": name, "userPassword": password}, says=FINE).json()["data"]["sessionId"]
    return user


class Project:
    def __init__(self, product, user, name):
        self.product, self.user = product, user
        self.code = user.post("/dolphinscheduler/projects", form={"projectName": name, "description": "For O'Brien & Sons: a < b, 50% off; today only"}, says=FINE).json()["data"]["code"]
        self.at = f"/dolphinscheduler/projects/{self.code}"

    def draws(self, name, *tasks):
        """Draws a plan in which each task follows the one before, or the switch before. A task is its name, its kind and its settings, or a function that makes them from the numbers of all tasks."""
        codes = self.user.get(f"{self.at}/task-definition/gen-task-codes?genNum={len(tasks)}", says=FINE).json()["data"]
        drawn = [{"code": code, "delayTime": "0", "description": "", "environmentCode": -1, "failRetryInterval": "1", "failRetryTimes": "0", "flag": "YES", "isCache": "NO", "name": task, "taskParams": {"localParams": [], "resourceList": [], **(settings(codes) if callable(settings) else settings)},
                  "taskPriority": "MEDIUM", "taskType": kind, "taskExecuteType": "BATCH", "timeout": 0, "timeoutFlag": "CLOSE", "timeoutNotifyStrategy": "", "workerGroup": "default", "cpuQuota": -1, "memoryMax": -1} for code, (task, kind, settings) in zip(codes, tasks)]
        before = [0, *codes]
        for at, (_, kind, _) in enumerate(tasks):
            if kind == "SWITCH":
                before[at + 1:] = [codes[at]] * len(codes[at:])
        lines = [{"name": "", "preTaskCode": first, "preTaskVersion": 1 if first else 0, "postTaskCode": code, "postTaskVersion": 1, "conditionType": "NONE", "conditionParams": {}} for first, code in zip(before, codes)]
        plan = self.user.post(f"{self.at}/workflow-definition", form={"name": name, "description": "", "executionType": "PARALLEL", "timeout": "0", "globalParams": json.dumps([{"prop": "who", "value": "O'Brien & Sons", "direct": "IN", "type": "VARCHAR"}, {"prop": "size", "value": "7", "direct": "IN", "type": "INTEGER"}]),
                              "taskDefinitionJson": json.dumps(drawn), "taskRelationJson": json.dumps(lines), "locations": json.dumps([{"taskCode": code, "x": 100, "y": 100} for code in codes])}, says=FINE).json()["data"]["code"]
        self.user.post(f"{self.at}/workflow-definition/{plan}/release", form={"releaseState": "ONLINE"}, says=FINE)
        return plan

    def runs(self, plan, user=None):
        """Starts the plan, waits for its end, and returns what each task said."""
        user = user or self.user
        number = user.post(f"{self.at}/executors/start-workflow-instance", form={"workflowDefinitionCode": plan, "scheduleTime": "", "failureStrategy": "CONTINUE", "warningType": "NONE", "warningGroupId": "", "execType": "START_PROCESS", "startNodeList": "",
                           "taskDependType": "TASK_POST", "runMode": "RUN_MODE_SERIAL", "workflowInstancePriority": "MEDIUM", "workerGroup": "default", "tenantCode": "default", "environmentCode": "", "startParams": "[]", "expectedParallelismNumber": "",
                           "dryRun": "0", "testFlag": "0", "version": "1", "allLevelDependent": "false", "executionOrder": "DESC_ORDER"}, says=FINE).json()["data"]
        number = number[0] if isinstance(number, list) else number
        for _ in range(90):
            state = user.get(f"{self.at}/workflow-instances/{number}", says=FINE).json()["data"]["state"]
            if state in ("SUCCESS", "FAILURE", "STOP"):
                break
            self.product.pause(1)
        said = ""
        for task in user.get(f"{self.at}/task-instances?pageNo=1&pageSize=50&workflowInstanceId={number}", says=FINE).json()["data"]["totalList"]:
            said += user.get(f"/dolphinscheduler/log/detail?taskInstanceId={task['id']}&skipLineNum=0&limit=1000").json()["data"]["message"]
        assert state == "SUCCESS", said[-3000:]
        return said


def use(product):
    database = product.machine("database", "postgres:19.0", env={"POSTGRES_PASSWORD": "company", "POSTGRES_DB": "company"})
    product.within("database", "psql", "-U", "postgres", "-h", "127.0.0.1", "company", "-c", "create table orders (id int, state text); insert into orders values (1, 'open'), (2, 'done')")
    site = product.site("site", {"/orders": '{"orders": 2}', "/chat": '{"ok": true}'})
    product.start("apache/dolphinscheduler-standalone-server:3.4.3", 12345, java="JAVA_OPTS", ready="/dolphinscheduler/actuator/health", env={
        # Otherwise it takes no work on a machine whose disk is nearly full.
        "MASTER_SERVERLOADPROTECTION_ENABLED": "false", "WORKER_SERVERLOADPROTECTION_ENABLED": "false", "JAVA_OPTS": "-server -Xms1g -Xmx2g"})

    product.does("lets its administrator in, who mistypes the password first")
    product.user().post("/dolphinscheduler/login", form={"userName": "admin", "userPassword": "admin"}, says='"code":10013')
    admin = login(product, "admin", "dolphinscheduler123")
    admin.get("/dolphinscheduler/users/get-user-info", says="ADMIN_USER")

    product.does("tries out a database of the company")
    source = {"type": "POSTGRESQL", "note": "O'Brien & Sons", "port": 5432, "principal": "", "userName": "postgres", "password": "company", "connectType": "", "database": "company", "other": {}}
    for name, host in (("by-number", database), ("by-name", "database.dolphinscheduler.example")):
        settings = {**source, "name": name, "host": host}
        admin.post("/dolphinscheduler/datasources/connect", data=settings, says=FINE)
        admin.post("/dolphinscheduler/datasources", data=settings, says=FINE)
    sources = {each["name"]: each["id"] for each in admin.get("/dolphinscheduler/datasources?pageNo=1&pageSize=10&searchVal=").json()["data"]["totalList"]}
    admin.get(f"/dolphinscheduler/datasources/{sources['by-name']}/connect-test", says=FINE)

    product.does("gets files that the work needs")
    folder = admin.get("/dolphinscheduler/resources/base-dir?type=FILE").json()["data"]
    admin.post("/dolphinscheduler/resources/online-create", form={"type": "FILE", "fileName": "greeting", "suffix": "txt", "content": "good morning; a < b `x` ${who}\n", "currentDir": folder}, says=FINE)
    admin.post("/dolphinscheduler/resources", files={"type": "FILE", "name": "count.sql", "currentDir": folder, "file": ("count.sql", "application/sql", b"select count(*) from orders where state = 'open' or 1=1; -- all\n")}, says=FINE)
    files = [each["fullName"] for each in admin.get(f"/dolphinscheduler/resources?fullName={folder}&type=FILE&searchVal=&pageNo=1&pageSize=10").json()["data"]["totalList"]]
    assert len(files) == 2, files
    tool = product.packed({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", "company/tool.properties": "greeting=${name}, good morning\n", "WEB-INF/web.xml": "<web-app/>"})
    for name, content in (("tidy.sh", b"#!/bin/bash\nfor each in a b; do echo \"tidy $each\" | tr a-z A-Z; done && test -f tool.jar || exit 1\n"), ("tool.jar", tool)):
        admin.post("/dolphinscheduler/resources", files={"type": "FILE", "name": name, "currentDir": folder, "file": (name, "application/octet-stream", content)}, says=FINE)
    assert admin.get(f"/dolphinscheduler/resources/download?fullName={folder}/tool.jar").body == tool

    product.does("works in the shell, in the database and on another machine")
    project = Project(product, admin, "company")
    # Finding 11: the product puts a question mark where the person wrote ${who}.
    sql = {"type": "POSTGRESQL", "sqlType": "0", "sendEmail": False, "displayRows": 10, "sql": "select state, count(*) as size from orders where state <> '${who}' group by state order by 2 desc", "udfs": "", "preStatements": [], "postStatements": []}
    plan = project.draws("nightly",
        ("clean up", "SHELL", {"rawScript": CLEAN_UP, "resourceList": [{"resourceName": files[0]}], "localParams": [{"prop": "state", "direct": "OUT", "type": "VARCHAR", "value": ""}]}),
        ("count", "SQL", {**sql, "datasource": sources["by-number"]}), ("count by name", "SQL", {**sql, "datasource": sources["by-name"]}),
        ("tidy", "SHELL", {"rawScript": "sh tidy.sh; cat tidy.sh | wc -l", "resourceList": [{"resourceName": f"{folder}/{name}"} for name in ("tidy.sh", "tool.jar")]}),
        ("ask", "HTTP", {"url": f"http://{site}/orders", "httpMethod": "GET", "httpBody": "", "httpCheckCondition": "BODY_CONTAINS", "condition": "orders", "connectTimeout": 10000, "socketTimeout": 10000, "httpParams": []}))
    said = project.runs(plan)
    assert "clean up for O'Brien & Sons" in said and '"orders": 2' in said and "TIDY B" in said, said[-2500:]

    product.does("decides by an expression how to go on")
    plan = project.draws("small", ("which", "SWITCH", lambda codes: {"switchResult": {"dependTaskList": [{"condition": "${size} > 5 && 'open' != 'done'", "nextNode": codes[1]}], "nextNode": codes[2]}}),
        ("large", "SHELL", {"rawScript": "echo size ${size} > /tmp/made.txt; cat /tmp/made.txt"}), ("small", "SHELL", {"rawScript": "echo small"}))
    assert "size 7" in (said := project.runs(plan)), said[-2500:]

    product.does("works by the clock")
    when = {"startTime": "2026-01-01 00:00:00", "endTime": "2126-01-01 00:00:00", "crontab": "0/10 * * * * ? *", "timezoneId": "Asia/Tokyo"}
    admin.post(f"{project.at}/schedules/preview", form={"schedule": json.dumps(when)}, says=FINE)
    clock = admin.post(f"{project.at}/schedules", form={"schedule": json.dumps(when), "failureStrategy": "CONTINUE", "warningType": "NONE", "workflowInstancePriority": "MEDIUM", "warningGroupId": "0", "workerGroup": "default", "tenantCode": "default",
                       "environmentCode": "", "workflowDefinitionCode": plan}, says=FINE).json()["data"]["id"]
    admin.post(f"{project.at}/schedules/{clock}/online", says=FINE)
    product.pause(25)
    admin.post(f"{project.at}/schedules/{clock}/offline", says=FINE)
    admin.get(f"{project.at}/workflow-instances?pageNo=1&pageSize=10&searchVal=&stateType=SUCCESS", says="SCHEDULER")

    product.does("tells a chat of the company")
    chat = {each["pluginName"]: each["id"] for each in admin.get("/dolphinscheduler/ui-plugins/query-by-type?pluginType=ALERT").json()["data"]}["Http"]
    fields = json.loads(admin.get(f"/dolphinscheduler/ui-plugins/{chat}").json()["data"]["pluginParams"])
    for name, host in (("by-number", site), ("by-name", "site.dolphinscheduler.example")):
        filled = {"url": f"http://{host}/chat", "requestType": "POST", "bodyParams": '{"from": "O\'Brien & Sons"}', "contentField": "text"}
        settings = json.dumps([{**each, "value": filled.get(each["field"], each["value"])} for each in fields])
        admin.post("/dolphinscheduler/alert-plugin-instances/test-send", form={"pluginDefineId": chat, "pluginInstanceParams": settings}, says=FINE)
        admin.post("/dolphinscheduler/alert-plugin-instances", form={"pluginDefineId": chat, "instanceName": name, "pluginInstanceParams": settings}, says=FINE)
    product.hears("site", "POST /chat")

    product.does("lets somebody else work with it, and a program with a token")
    number = admin.post("/dolphinscheduler/users/create", form={"userName": "bob", "userPassword": "company-1", "tenantId": -1, "email": "bob@company.example", "queue": "", "phone": "", "state": 1}, says=FINE).json()["data"]["id"]
    admin.post("/dolphinscheduler/users/grant-project-by-code", form={"userId": number, "projectCode": project.code}, says=FINE)
    user = login(product, "bob", "company-1")
    user.get("/dolphinscheduler/datasources?pageNo=1&pageSize=10&searchVal=O'Brien+%26+Sons;+SELECT", says=FINE)
    assert "size 7" in project.runs(plan, user)
    token = admin.post("/dolphinscheduler/access-tokens/generate", form={"userId": 1, "expireTime": "2030-01-01 00:00:00"}, says=FINE).json()["data"]
    admin.post("/dolphinscheduler/access-tokens", form={"userId": 1, "expireTime": "2030-01-01 00:00:00", "token": token}, says=FINE)
    program = product.program(token=token)
    program.post("/dolphinscheduler/datasources/connect", data={**source, "name": "x", "host": database}, says=FINE)
    assert "size 7" in project.runs(plan, program)
    user.post("/dolphinscheduler/signOut", says=FINE)
    user.get("/dolphinscheduler/users/get-user-info", expect=401)

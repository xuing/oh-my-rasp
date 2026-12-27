"""Flink: people bring a program as a JAR and run it in the dashboard, and write SQL. It ships without a login."""
import time

IMAGE = "flink:2.3.1-java21"
WORDS = "Tea and cups at O'Brien & Sons\n50% off; today only, a < b\nC:\\Program Files\\x and ../tea ${name}\n"
TYPED = b"""SET 'execution.runtime-mode' = 'batch';
SET 'sql-client.execution.result-mode' = 'tableau';
SELECT kind, COUNT(*) AS how_many FROM (VALUES ('tea; it''s'), ('tea; it''s'), ('cup')) AS g(kind) GROUP BY kind;
QUIT;
"""
# As in the publisher's own guide: one machine with all three parts of the cluster. Each gets the agent.
START = """export FLINK_ENV_JAVA_OPTS_JM="$AGENT" FLINK_ENV_JAVA_OPTS_TM="$AGENT" FLINK_ENV_JAVA_OPTS_SQL_GATEWAY="$AGENT"
bin/taskmanager.sh start && bin/sql-gateway.sh start -Dsql-gateway.endpoint.rest.address=0.0.0.0 && exec bin/jobmanager.sh start-foreground"""


def ends(user, job, how="FINISHED"):
    """Waits until the job has come to its end."""
    for _ in range(90):
        state = user.get(f"/jobs/{job}").json()["state"]
        if state == how:
            return
        assert state not in ("FAILED", "CANCELED", "FINISHED"), (state, user.get(f"/jobs/{job}/exceptions").text[:1500])
        time.sleep(1)
    raise AssertionError(f"the job is still {state}")


class Session:
    """Somebody's work in the SQL gateway: each statement runs, and its rows come page by page."""

    def __init__(self, user):
        self.user, self.gateway = user, user.base.replace(":8081", ":8083")
        self.at = f"{self.gateway}/v1/sessions/" + user.post(f"{self.gateway}/v1/sessions", data={"sessionName": "ann", "properties": {"execution.runtime-mode": "batch"}}).json()["sessionHandle"]

    def asks(self, statement, says=""):
        page = f"{self.at}/operations/" + self.user.post(f"{self.at}/statements", data={"statement": statement}).json()["operationHandle"] + "/result/0?rowFormat=JSON"
        rows = []
        for _ in range(600):
            said = self.user.get(page).json()
            rows += [row["fields"] for row in said.get("results", {}).get("data", [])]
            if said["resultType"] == "EOS":
                assert says in " | ".join(str(value) for row in rows for value in row), rows
                return
            page = self.gateway + said.get("nextResultUri", page.removeprefix(self.gateway))
            time.sleep(0.1)
        raise AssertionError(f"no end of {statement}")


def use(product):
    product.start(IMAGE, 8081, "bash", "-c", START, java="AGENT", ready="/overview", env={"TASK_MANAGER_NUMBER_OF_TASK_SLOTS": "4"})
    feed = product.machine("feed", "nginx:1.31.11-alpine-slim", "sh", "-c", "while true; do printf 'tea cup tea\\n'; sleep 1; done | nc -lk -p 9000")
    product.within("", "sh", "-c", "cat > /tmp/words.txt", stdin=WORDS.encode())
    ann = product.user()
    for _ in range(60):
        if ann.get("/taskmanagers").json()["taskmanagers"]:
            break
        product.pause(1)

    product.does("looks at the dashboard")
    ann.get("/", says="<title>Apache Flink")
    for page in ("/config", "/jobs/overview", "/jobmanager/config", "/jobmanager/metrics", "/jobmanager/logs", "/jobmanager/log", "/jobmanager/thread-dump"):
        ann.get(page)
    worker = ann.get("/taskmanagers").json()["taskmanagers"][0]["id"]
    for page in ("", "/logs", "/log", "/metrics?get=Status.JVM.CPU.Load"):
        ann.get(f"/taskmanagers/{worker}{page}")
    log = next(each["name"] for each in ann.get("/jobmanager/logs").json()["logs"] if each["name"].endswith(".log"))
    ann.get(f"/jobmanager/logs/{log}", says="Starting")

    product.does("brings a program and runs it")
    brought = {}
    for name in ("streaming/WordCount", "streaming/SocketWindowWordCount", "streaming/TopSpeedWindowing"):
        program = product.fetch(f"/opt/flink/examples/{name}.jar")
        said = ann.post("/jars/upload", files={"jarfile": (name.split("/")[1] + ".jar", "application/java-archive", program)}, says="success").json()
        brought[name.split("/")[1]] = said["filename"].split("/")[-1]
    ann.get("/jars", says="WordCount.jar")
    count = {"entryClass": "org.apache.flink.streaming.examples.wordcount.WordCount", "parallelism": 1, "programArgsList": ["--input", "/tmp/words.txt", "--output", "file:///tmp/counted"]}
    ann.post(f"/jars/{brought['WordCount']}/plan", data=count, says="Source")
    job = ann.post(f"/jars/{brought['WordCount']}/run", data=count).json()["jobid"]
    ends(ann, job)
    assert "(tea,2)" in product.within("", "sh", "-c", "cat $(find /tmp/counted -type f)")
    ann.get(f"/jobs/{job}/plan", says="nodes")
    ann.get(f"/jobs/{job}/config", says="execution-config")

    product.does("lets a program listen to a machine of the company, keeps where it is, and goes on from there")
    job = ann.post(f"/jars/{brought['SocketWindowWordCount']}/run", data={"programArgsList": ["--hostname", feed, "--port", "9000"]}).json()["jobid"]
    product.pause(8)
    assert "tea : " in product.within("", "sh", "-c", "cat /opt/flink/log/*taskexecutor*.out"), "it heard nothing"
    ann.ask("PATCH", f"/jobs/{job}?mode=cancel", expect=202)
    ends(ann, job, "CANCELED")
    job = ann.post(f"/jars/{brought['TopSpeedWindowing']}/run", data={}).json()["jobid"]
    product.pause(5)
    request = ann.post(f"/jobs/{job}/savepoints", data={"target-directory": "file:///tmp/savepoints", "cancel-job": True}, expect=202).json()["request-id"]
    for _ in range(60):
        said = ann.get(f"/jobs/{job}/savepoints/{request}").json()
        if said["status"]["id"] == "COMPLETED":
            break
        product.pause(1)
    where = said["operation"]["location"]
    job = ann.post(f"/jars/{brought['TopSpeedWindowing']}/run", data={"savepointPath": where, "allowNonRestoredState": True}).json()["jobid"]
    product.pause(5)
    ann.get(f"/jobs/{job}/checkpoints", says=where.split("/")[-1])
    ann.ask("PATCH", f"/jobs/{job}?mode=cancel", expect=202)

    product.does("writes SQL")
    sql = Session(ann)
    sql.asks("CREATE TABLE goods (name STRING, size INT, price DECIMAL(10, 2), sold TIMESTAMP(3)) WITH ('connector' = 'filesystem', 'path' = 'file:///tmp/goods', 'format' = 'csv')")
    sql.asks("""INSERT INTO goods VALUES ('O''Brien & Sons: a < b', 3, 12.50, TIMESTAMP '2026-12-26 09:00:00'), -- it's new
  ('50% off; today only // "C:\\Program Files\\x"', 9, 2.00, TIMESTAMP '2026-12-26 10:00:00'), ('${name} and ../tea */', 1, 0.5, TIMESTAMP '2026-12-26 11:30:00')""")
    sql.asks("SHOW TABLES", says="goods")
    sql.asks("DESCRIBE goods", says="DECIMAL")
    sql.asks("""SELECT name, size * 2 AS twice, CASE WHEN size > 2 THEN 'it''s "big"; {1}' ELSE 'small\\n' END AS kind, UPPER(name)
FROM goods WHERE name LIKE '%O''Brien%' OR size BETWEEN 5 AND 9 ORDER BY price DESC LIMIT 10 -- the best ones""", says='it\'s "big"; {1}')
    sql.asks("CREATE VIEW sizes AS SELECT CASE WHEN size > 2 THEN 'big' ELSE 'small' END AS kind, price, name FROM goods /* all */")
    sql.asks("SELECT kind, COUNT(*) AS how_many, SUM(price) AS total, LISTAGG(REGEXP_EXTRACT(name, '([A-Z]\\w+)', 1), ', ') FROM sizes GROUP BY kind HAVING COUNT(*) > 1", says="big | 2 | 14.5")
    sql.asks("SELECT name, RANK() OVER (PARTITION BY size > 2 ORDER BY price DESC) AS place FROM goods", says="50% off")
    sql.asks("EXPLAIN SELECT name FROM goods WHERE size = 3 OR 1 = 1", says="goods")
    sql.asks("CREATE TEMPORARY FUNCTION latest AS 'org.apache.flink.table.examples.java.functions.LastDatedValueFunction' USING JAR '/opt/flink/examples/table/AdvancedFunctionsExample.jar'")
    sql.asks("SELECT latest(name, CAST(sold AS DATE)) FROM goods", says="O'Brien & Sons: a < b")
    user_error = ann.post(f"{sql.at}/statements", data={"statement": "SELEC name FROM goods"}).json()["operationHandle"]
    ann.get(f"{sql.at}/operations/{user_error}/result/0?rowFormat=JSON", expect=(200, 500))
    ann.ask("DELETE", sql.at)

    # Most people start their programs like this. The client works out the plan and sends it as a serialized object, together with the program.
    product.does("runs programs from the command line on somebody's own machine")
    server = product.base.split("//")[1]
    # The script that the image starts with writes the settings anew, and a client that reads them meanwhile finds none.
    product.machine("home", IMAGE, "infinity", options=("--network", "ohmyrasp-everyday-outside", "--entrypoint", "sleep"))
    def types(*command, says="", stdin=b""):
        said = product.within("home", *command, stdin=stdin, seconds=1)
        assert says in said, (command, said[-1500:])
        return said
    types("flink", "run", "-m", server, "examples/streaming/WordCount.jar", "--input", "/tmp/words.txt", "--output", "file:///tmp/counted-at-home", says="has finished")
    assert "(tea,2)" in product.within("", "sh", "-c", "cat $(find /tmp/counted-at-home -type f)")
    job = types("flink", "run", "-d", "-m", server, "examples/streaming/TopSpeedWindowing.jar", says="JobID").split("JobID ")[1].split()[0]
    types("flink", "list", "-m", server, says=job)
    types("flink", "savepoint", "-m", server, job, "file:///tmp/savepoints-at-home", says="Savepoint completed")
    types("flink", "cancel", "-m", server, job, says="Cancelled job")
    types("sql-client.sh", "gateway", "--endpoint", server.replace(":8081", ":8083"), stdin=TYPED, says="tea; it's")

    product.does("removes a program")
    ann.ask("DELETE", f"/jars/{brought['WordCount']}")
    assert "/WordCount.jar" not in ann.get("/jars").text

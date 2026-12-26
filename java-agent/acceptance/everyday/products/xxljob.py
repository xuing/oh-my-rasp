"""XXL-JOB: an administrator tells it which machines run the jobs, writes a script, and lets it run."""
import urllib.request

TABLES = "https://raw.githubusercontent.com/xuxueli/xxl-job/{version}/doc/db/tables_xxl_job.sql"
VERSION = "3.5.0"


def use(product):
    # The publisher keeps the tables beside the source and not in the image.
    tables = urllib.request.urlopen(TABLES.format(version=VERSION), timeout=60).read()
    database = product.machine("database", "mysql:5.7", "--character-set-server=utf8mb4", env={"MYSQL_ROOT_PASSWORD": "company"})
    product.within("database", "mysql", "-h127.0.0.1", "-uroot", "-pcompany", "-e", "select 1")
    product.within("database", "mysql", "-h127.0.0.1", "-uroot", "-pcompany", "--default-character-set=utf8mb4", stdin=tables)
    worker = product.site("worker", '{"code":200}')
    product.start(f"xuxueli/xxl-job-admin:{VERSION}", 8080, ready="/auth/login", env={
        "PARAMS": f"--spring.datasource.url=jdbc:mysql://{database}:3306/xxl_job?useUnicode=true&characterEncoding=UTF-8&useSSL=false --spring.datasource.password=company --spring.datasource.username=root"})
    fine = '"code":200'

    product.does("lets its administrator in, who mistypes the password first")
    product.user().post("/auth/doLogin", form={"userName": "admin", "password": "1234567"}, says="账号或密码错误")
    admin = product.user()
    admin.post("/auth/doLogin", form={"userName": "admin", "password": "123456", "ifRemember": "on"}, says=fine)
    admin.get("/dashboard", says="html")

    product.does("is told which machines run the jobs")
    groups = {}
    for name, address in (("by-number", f"http://{worker}:80/"), ("by-name", "http://worker.xxljob.example/named/")):
        admin.post("/jobgroup/insert", form={"appname": name, "name": "O'Brien & Sons", "addressType": "1", "addressList": address}, says=fine)
        groups[name] = admin.post("/jobgroup/pageList", form={"offset": 0, "pagesize": 10, "appname": name, "name": ""}, says=name).json()["data"]["data"][0]["id"]

    product.does("gets jobs that are scripts, and starts them")
    job = {"author": "O'Brien & Sons", "alarmEmail": "", "scheduleType": "CRON", "scheduleConf": "0 0 3 * * ?", "glueType": "GLUE_SHELL",
           "glueSource": "#!/bin/bash\necho \"clean up ${1:-all}\"\ndf -h | grep -v tmpfs; exit 0\n", "glueRemark": "first", "executorHandler": "", "executorParam": "50% off; today only",
           "executorRouteStrategy": "FIRST", "childJobId": "", "misfireStrategy": "DO_NOTHING", "executorBlockStrategy": "SERIAL_EXECUTION", "executorTimeout": 0, "executorFailRetryCount": 0}
    numbers = {}
    for name, path in (("by-number", "/trigger"), ("by-name", "/named/trigger")):
        numbers[name] = admin.post("/jobinfo/insert", form={**job, "jobGroup": groups[name], "name": f"Clean up {name}"}, says=fine).json()["data"]
        admin.post("/jobinfo/trigger", form={"id": numbers[name], "executorParam": "a < b", "addressList": ""}, says=fine)
        product.hears("worker", f"POST {path}")
    admin.post("/joblog/pageList", form={"offset": 0, "pagesize": 10, "jobGroup": groups["by-number"], "jobId": numbers["by-number"], "logStatus": -1, "filterTime": ""}, says="triggerMsg")

    product.does("starts a job on a machine that somebody types in")
    admin.post("/jobinfo/trigger", form={"id": numbers["by-number"], "executorParam": "", "addressList": f"http://{worker}:80/typed/"}, says=fine)
    product.hears("worker", "POST /typed/trigger")

    product.does("gets another version of the script")
    admin.get(f"/jobcode?jobId={numbers['by-number']}", says="clean up")
    admin.post("/jobcode/save", form={"id": numbers["by-number"], "glueSource": "#!/bin/bash\ncat <<'END'\n<b>done</b>\nEND\ndate\n", "glueRemark": "says the date"}, says=fine)

    product.does("runs a job by the clock, every ten seconds")
    often = admin.post("/jobinfo/insert", form={**job, "jobGroup": groups["by-number"], "name": "Beat", "scheduleType": "FIX_RATE", "scheduleConf": "10"}, says=fine).json()["data"]
    admin.post("/jobinfo/start", form={"ids[]": often}, says=fine)
    product.pause(25)
    admin.post("/jobinfo/stop", form={"ids[]": often}, says=fine)
    beats = admin.post("/joblog/pageList", form={"offset": 0, "pagesize": 10, "jobGroup": groups["by-number"], "jobId": often, "logStatus": -1, "filterTime": ""}).json()["data"]["total"]
    assert beats > 0, "no job ran"

    product.does("lets somebody else start the jobs of one group")
    admin.post("/user/insert", form={"username": "worker", "password": "company-1", "role": 0, "permission": groups["by-name"]}, says=fine)
    user = product.user()
    user.post("/auth/doLogin", form={"userName": "worker", "password": "company-1"}, says=fine)
    user.post("/jobinfo/pageList", form={"offset": 0, "pagesize": 10, "jobGroup": groups["by-name"], "triggerStatus": -1, "name": "", "executorHandler": "", "author": "O'Brien"}, says="Clean up")
    user.post("/jobinfo/trigger", form={"id": numbers["by-name"], "executorParam": "../2026", "addressList": f"http://{worker}:80/user/"}, says=fine)
    product.hears("worker", "POST /user/trigger")
    user.post("/auth/logout", says=fine)

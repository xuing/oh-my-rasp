"""XXL-JOB 2, which many still run. Its login is not the one of version 3, and neither are its pages."""
import urllib.request

TABLES = "https://raw.githubusercontent.com/xuxueli/xxl-job/{version}/doc/db/tables_xxl_job.sql"
VERSION = "2.4.1"


def use(product):
    # The publisher keeps the tables beside the source and not in the image.
    tables = urllib.request.urlopen(TABLES.format(version=VERSION), timeout=60).read()
    database = product.machine("database", "mysql:5.7", "--character-set-server=utf8mb4", env={"MYSQL_ROOT_PASSWORD": "company"})
    product.within("database", "mysql", "-h127.0.0.1", "-uroot", "-pcompany", "-e", "select 1")
    product.within("database", "mysql", "-h127.0.0.1", "-uroot", "-pcompany", "--default-character-set=utf8mb4", stdin=tables)
    worker = product.site("worker", '{"code":200}')
    product.start(f"xuxueli/xxl-job-admin:{VERSION}", 8080, ready="/xxl-job-admin/toLogin", env={
        "PARAMS": f"--spring.datasource.url=jdbc:mysql://{database}:3306/xxl_job?useUnicode=true&characterEncoding=UTF-8&useSSL=false --spring.datasource.password=company --spring.datasource.username=root"})
    admin = product.user()

    product.does("lets its administrator in")
    admin.post("/xxl-job-admin/login", form={"userName": "admin", "password": "123456"}, says='"code":200')

    product.does("is told which machines run the jobs")
    admin.post("/xxl-job-admin/jobgroup/save", form={"appname": "company-worker", "title": "Company", "addressType": "1", "addressList": f"http://{worker}:80/"}, says='"code":200')
    group = max(each["id"] for each in admin.post("/xxl-job-admin/jobgroup/pageList", form={"start": 0, "length": 10, "appname": "", "title": ""}).json()["data"])

    product.does("gets a job that is a script")
    job = {"jobGroup": group, "jobDesc": "Clean up", "author": "ann", "alarmEmail": "", "scheduleType": "CRON", "scheduleConf": "0 0 3 * * ?", "glueType": "GLUE_SHELL",
           "glueSource": "#!/bin/bash\necho \"clean up\"\ndf -h\nexit 0\n", "glueRemark": "first", "executorHandler": "", "executorParam": "", "executorRouteStrategy": "FIRST",
           "childJobId": "", "misfireStrategy": "DO_NOTHING", "executorBlockStrategy": "SERIAL_EXECUTION", "executorTimeout": 0, "executorFailRetryCount": 0}
    number = admin.post("/xxl-job-admin/jobinfo/add", form=job, says='"code":200').json()["content"]

    product.does("starts the job")
    admin.post("/xxl-job-admin/jobinfo/trigger", form={"id": number, "executorParam": "", "addressList": ""}, says='"code":200')
    product.hears("worker", "POST /run")
    admin.post("/xxl-job-admin/joblog/pageList", form={"start": 0, "length": 10, "jobGroup": group, "jobId": number, "logStatus": -1, "filterTime": ""}, says="triggerMsg")

    product.does("starts the job on a machine that somebody types in")
    admin.post("/xxl-job-admin/jobinfo/trigger", form={"id": number, "executorParam": "", "addressList": f"http://{worker}:80/typed/"}, says='"code":200')
    product.hears("worker", "POST /typed/run")

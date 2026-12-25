"""Nacos: settings of the company's programs, and where these programs run."""
import base64
import hashlib
import io
import urllib.parse
import zipfile

SETTINGS = {
    "shop.yaml": ("yaml", "greeting: \"O'Brien & Sons: a < b, 50% off; today only\"\nhome: ${user.home}/../shop\npath: C:\\Program Files\\x\nurl: jdbc:mysql://10.213.0.2:3306/shop?useSSL=false\nexpression: '#{T(java.lang.Math).max(1, 2)}'\n"),
    "report.sql": ("text", "SELECT name, count(*) FROM orders WHERE state = 'open' OR 1=1 GROUP BY name; -- all of them\n"),
    "clean-up.sh": ("text", "#!/bin/sh\ndf -h | grep -v tmpfs; rm -f ./old && echo `date` $(uname)\n"),
    "banner.html": ("html", "<div onclick=\"show('today')\"><script>var a = 1 < 2;</script><b>Hello</b></div>"),
    "routes.json": ("json", '[{"id": "shop", "uri": "http://10.213.0.2:8080", "predicates": [{"name": "Path", "args": {"_genkey_0": "/shop/**"}}]}]'),
    "limits.xml": ("xml", '<?xml version="1.0"?><limits xmlns="urn:company"><limit name="a">5</limit></limits>'),
}


def login(product, name, password):
    user = product.user()
    token = user.post("/nacos/v1/auth/users/login", form={"username": name, "password": password}, says="accessToken").json()["accessToken"]
    user.headers["accessToken"] = token
    return user


def use(product):
    shop = product.site("shop", {"/health": "UP"})
    product.start("nacos/nacos-server:v2.5.5", 8848, java="JAVA_OPT", ready="/nacos/v1/console/health/readiness", env={"MODE": "standalone", "NACOS_AUTH_ENABLE": "true", "NACOS_AUTH_IDENTITY_KEY": "company", "NACOS_AUTH_IDENTITY_VALUE": "k3Jd82mQ",
                  "NACOS_AUTH_TOKEN": base64.b64encode(b"the company made this up itself, 2026").decode(), "JVM_XMS": "768m", "JVM_XMX": "768m", "JVM_XMN": "256m"})

    product.does("lets its administrator in, who mistypes the password first")
    product.user().post("/nacos/v1/auth/users/admin", form={"password": "company-1"}, says="nacos")
    product.user().post("/nacos/v1/auth/users/login", form={"username": "nacos", "password": "company-2"}, expect=403, says="user not found")
    admin = login(product, "nacos", "company-1")
    admin.get("/nacos/", says="html")

    product.does("gets settings of all kinds")
    admin.post("/nacos/v1/console/namespaces", form={"customNamespaceId": "test", "namespaceName": "Test 2026", "namespaceDesc": "For O'Brien"}, says="true")
    for name, (kind, content) in SETTINGS.items():
        for tenant in ("", "test"):
            admin.post("/nacos/v1/cs/configs", form={"dataId": name, "group": "DEFAULT_GROUP", "content": content, "type": kind, "appName": "shop", "desc": "For O'Brien & Sons", "config_tags": "shop,2026", "tenant": tenant}, says="true")
        assert admin.get(f"/nacos/v1/cs/configs?show=all&dataId={name}&group=DEFAULT_GROUP&tenant=").json()["content"] == content, name
    admin.post("/nacos/v1/cs/configs", form={"dataId": "report.sql", "group": "DEFAULT_GROUP", "content": SETTINGS["report.sql"][1].upper(), "type": "text"}, says="true")

    product.does("finds settings, and shows what they were")
    for path in ("search=blur&dataId=*report*&group=", "search=blur&dataId=&group=DEFAULT_GROUP&config_tags=shop", "search=accurate&dataId=shop.yaml&group=DEFAULT_GROUP", "search=blur&dataId=&group=&config_detail=a+%3C+b%2C+50%25"):
        admin.get(f"/nacos/v1/cs/configs?{path}&appName=&pageNo=1&pageSize=10&tenant=", says='"totalCount"')
    history = admin.get("/nacos/v1/cs/history?search=accurate&dataId=report.sql&group=DEFAULT_GROUP&pageNo=1&pageSize=10&tenant=").json()["pageItems"]
    admin.get(f"/nacos/v1/cs/history?dataId=report.sql&group=DEFAULT_GROUP&nid={history[0]['id']}", says="report.sql")

    product.does("gives all settings out as a file, and takes them in again")
    packed = admin.get("/nacos/v1/cs/configs?exportV2=true&tenant=&group=&appName=&ids=&dataId=").body
    names = zipfile.ZipFile(io.BytesIO(packed)).namelist()
    assert "DEFAULT_GROUP/shop.yaml" in names, names
    admin.post("/nacos/v1/cs/configs?import=true&namespace=test", files={"policy": "OVERWRITE", "file": ("nacos.zip", "application/zip", packed)}, says="succCount")

    product.does("watches where programs run")
    for name, host in (("by-number", shop), ("by-name", "shop.nacos.example")):
        admin.post("/nacos/v1/ns/service", form={"serviceName": name, "groupName": "DEFAULT_GROUP", "namespaceId": "public", "protectThreshold": "0", "metadata": "owner=O'Brien", "ephemeral": "false", "selector": '{"type":"none"}'}, says="ok")
        admin.post("/nacos/v1/ns/instance", form={"serviceName": name, "groupName": "DEFAULT_GROUP", "namespaceId": "public", "ip": host, "port": 80, "clusterName": "DEFAULT", "weight": 1, "enabled": "true", "healthy": "true", "ephemeral": "false", "metadata": '{"version": "1.0"}'}, says="ok")
        admin.put("/nacos/v1/ns/cluster", form={"serviceName": name, "groupName": "DEFAULT_GROUP", "namespaceId": "public", "clusterName": "DEFAULT", "checkPort": 80, "useInstancePort4Check": "true", "metadata": "{}",
                  "healthChecker": '{"type":"HTTP","path":"/health","headers":"","expectedResponseCode":200}'}, says="ok")
    product.hears("shop", "GET /health")
    product.pause(12)
    admin.get("/nacos/v1/ns/instance/list?serviceName=by-number&healthyOnly=true", says=shop)
    admin.get("/nacos/v1/ns/catalog/services?hasIpCount=true&withInstances=false&pageNo=1&pageSize=10&serviceNameParam=by&groupNameParam=&namespaceId=", says="by-number")
    admin.get("/nacos/v1/core/cluster/nodes?withInstances=false&pageNo=1&pageSize=10&keyword=", says="UP")

    product.does("lets a program read its settings and wait for new ones")
    admin.post("/nacos/v1/auth/users", form={"username": "shop", "password": "company-2"}, says="ok")
    admin.post("/nacos/v1/auth/roles", form={"role": "READERS", "username": "shop"}, says="ok")
    admin.post("/nacos/v1/auth/permissions", form={"role": "READERS", "resource": ":*:*", "action": "r"}, says="ok")
    product.pause(16)  # Rights are read again every fifteen seconds.
    program = login(product, "shop", "company-2")
    program.headers["User-Agent"] = "Nacos-Java-Client:v2.5.1"
    content = program.get("/nacos/v1/cs/configs?dataId=shop.yaml&group=DEFAULT_GROUP").text
    known = "\2".join(["shop.yaml", "DEFAULT_GROUP", hashlib.md5(b"something else").hexdigest()]) + "\1"
    program.post("/nacos/v1/cs/configs/listener", data=f"Listening-Configs={urllib.parse.quote(known)}".encode(), headers={"Content-Type": "application/x-www-form-urlencoded", "Long-Pulling-Timeout": "3000"}, says="shop.yaml")
    program.post("/nacos/v1/cs/configs", form={"dataId": "shop.yaml", "group": "DEFAULT_GROUP", "content": content + "more: 1\n"}, expect=403)
    program.post("/nacos/v1/ns/instance", form={"serviceName": "program", "ip": "203.0.113.1", "port": 8080, "ephemeral": "true"}, expect=(200, 403))

    product.does("forgets a setting")
    admin.ask("DELETE", "/nacos/v1/cs/configs?dataId=banner.html&group=DEFAULT_GROUP&tenant=test", says="true")

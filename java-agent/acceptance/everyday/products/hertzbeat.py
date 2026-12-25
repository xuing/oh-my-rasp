"""HertzBeat: its whole purpose is to watch the machines that somebody tells it about."""


def use(product):
    site = product.machine("site", "nginx:1.31.11-alpine-slim")
    product.start("apache/hertzbeat:latest", 1157, ready="/")
    admin = product.user()

    product.does("lets its administrator in")
    token = admin.post("/api/account/auth/form", data={"type": 0, "identifier": "admin", "credential": "hertzbeat"}).json()["data"]["token"]
    admin.headers["Authorization"] = f"Bearer {token}"

    product.does("tries out whether it can watch a site of the company")
    watch = {
        "monitor": {"name": "Site", "app": "website", "instance": site, "host": site, "intervals": 30, "scrape": "static", "labels": {}, "annotations": {}},
        "params": [{"field": field, "type": kind, "paramValue": value} for field, kind, value in
                   (("host", 1, site), ("port", 0, "80"), ("uri", 1, "/"), ("ssl", 1, "false"), ("method", 1, "GET"), ("timeout", 0, "6000"))]}
    admin.post("/api/monitor/detect", data=watch, says='"code":0')

    product.does("watches a site of the company")
    admin.post("/api/monitor", data=watch, says='"code":0')
    watch["monitor"] |= {"name": "Port", "app": "port"}
    watch["params"] = [{"field": field, "type": kind, "paramValue": value} for field, kind, value in (("host", 1, site), ("port", 0, "80"), ("timeout", 0, "6000"))]
    admin.post("/api/monitor/detect", data=watch, says='"code":0')
    admin.post("/api/monitor", data=watch, says='"code":0')

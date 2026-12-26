"""GitBucket: a company's Git repositories with issues and wikis."""
import os
import re
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlencode

PAGE = """<%@ page contentType="text/html;charset=UTF-8" %>
<p>It's open on <%= java.time.LocalDate.now() %>: ${1 + 1} cups; a < b</p>
"""
SCRIPT = """#!/bin/sh
cd "$(dirname "$0")/../web" && date && echo "50% off; today only" > /tmp/offer.txt
"""
FILES = {"web/index.jsp": PAGE, "bin/offer.sh": SCRIPT, "js/require.js": "define('tea', [], function () { return 'green'; });\n", "shop.sql": "-- the best tea\nSELECT name FROM tea WHERE owner = 'O''Brien' OR 1 = 1;\n",
         "pom.xml": "<project><modelVersion>4.0.0</modelVersion><groupId>company</groupId><artifactId>shop</artifactId><version>${revision}</version></project>\n"}
LABELS = """INSERT INTO LABEL (USER_NAME, REPOSITORY_NAME, LABEL_ID, LABEL_NAME, COLOR) VALUES ('root', 'cups', 90, 'it''s tea; 50% off', 'fbca04');
INSERT INTO LABEL (USER_NAME, REPOSITORY_NAME, LABEL_ID, LABEL_NAME, COLOR) VALUES ('root', 'cups', 91, 'a < b -- or not', 'c7def8');
"""
WORDS = "O'Brien & Sons: a < b in C:\\Program Files\\x; see ../notes, ${name} -- SELECT the best tea"


def push(product, name, password, files, says):
    """What a developer does with Git on his own machine."""
    with tempfile.TemporaryDirectory() as home:
        def git(*command):
            return subprocess.run(["git", "-c", "user.name=Ann O'Brien", "-c", "user.email=ann@company.example", *command], cwd=home, check=True, capture_output=True, text=True,
                                  env={"PATH": os.environ["PATH"], "HOME": home, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}).stdout
        git("clone", "-q", product.base.replace("://", f"://{name}:{password}@") + "/git/root/cups.git", ".")
        for file, content in files.items():
            (Path(home) / file).parent.mkdir(exist_ok=True)
            (Path(home) / file).write_text(content)
        git("add", "-A")
        git("commit", "-q", "-m", says)
        git("push", "-q", "origin", "HEAD")
        return git("log", "--format=%H", "-1").strip()


def use(product):
    hook = product.site("hook")
    product.start("ghcr.io/gitbucket/gitbucket:4.48.0", 8080, ready="/signin")

    def login(name, password, to="/"):
        user = product.user()
        user.get("/signin")
        assert user.post("/signin", form={"userName": name, "password": password, "hash": ""}, expect=302).headers["Location"].partition(";")[0].endswith(to), name
        return user

    product.does("lets its administrator in, who mistypes the password first")
    login("root", "rot", "/signin")
    admin = login("root", "root")
    admin.get("/admin/users", says="root")

    product.does("is told who works there")
    for name, words in (("ann", "Ann O'Brien"), ("bob", "Bob; or Robert -- it's 1 = 1")):
        admin.post("/admin/users/_newuser", form={"userName": name, "password": "Green-cups-1", "fullName": words, "mailAddress": f"{name}@company.example", "isAdmin": "false", "url": "", "description": WORDS, "fileId": ""}, expect=302)
    admin.get("/ann", says="Program Files")

    product.does("gets a repository, and files that somebody wrote in the browser")
    admin.post("/new", form={"owner": "root", "name": "cups", "description": WORDS, "isPrivate": "false", "initOption": "README", "sourceUrl": ""}, expect=302)
    product.wait("/root/cups/blob/main/README.md")
    admin.post("/root/cups/settings/collaborators", form={"collaborators": "ann:DEVELOPER"}, expect=302)

    def head():
        return re.search(r'name="commit" value="([0-9a-f]{40})"', admin.get("/root/cups/new/main").text).group(1)

    admin.post("/root/cups/create", form={"newFileName": "web/hello.jsp", "oldFileName": "", "branch": "main", "path": "", "message": "Say hello; it's < 5 lines", "newBranch": "false", "charset": "UTF-8", "lineSeparator": "LF", "hasBom": "false", "content": PAGE, "commit": head()}, expect=302)
    admin.get("/root/cups/blob/main/web/hello.jsp", says="LocalDate")
    file = admin.post("/upload/tmp", files={"file": ("offer of O'Brien; 50% off.sh", "application/x-sh", SCRIPT.encode())}).text
    admin.post("/root/cups/upload", form={"branch": "main", "path": "bin", "message": WORDS, "newBranch": "false", "uploadFiles": f"{file}:offer of O'Brien; 50% off.sh\n", "commit": head()}, expect=302)
    admin.get("/root/cups/tree/main/bin", says="50% off.sh")

    product.does("takes what a developer pushes with Git, and gives it as a ZIP")
    commit = push(product, "ann", "Green-cups-1", FILES, WORDS)
    ann = login("ann", "Green-cups-1")
    ann.get(f"/root/cups/commit/{commit}", says="LocalDate")
    ann.get("/root/cups/blob/main/bin/offer.sh", says="50% off")
    assert ann.get("/root/cups/archive/main.zip").body.startswith(b"PK")
    for words in ("O'Brien", "LocalDate.now()", "a < b", "SELECT name", "../web"):
        ann.get("/root/cups/search?" + urlencode({"q": words, "type": "code"}), says="root/cups")

    product.does("tells a machine inside what happens")
    hooks = {"ctype": "json", "token": "", "events.push": "on", "events.issues": "on", "events.issue_comment": "on"}
    for url in ("http://hook.gitbucket.example/hears/name", f"http://{hook}/hears/number"):
        admin.post("/root/cups/settings/hooks/test", form={"url": url, "ctype": "json", "token": ""})
        admin.post("/root/cups/settings/hooks/new", form={**hooks, "url": url}, expect=302)
        product.hears("hook", "POST " + url[url.index("/hears"):])

    product.does("keeps issues, and a wiki")
    ann.post("/root/cups/issues/new", form={"title": "It's broken; a < b", "content": f"{WORDS}\n\n```java\nRuntime.getRuntime().exec(\"date\");\n```\n<b>T(java.lang.Math).random()</b>", "labelNames": "", "assigneeUserNames": "", "milestoneId": "", "priorityId": ""}, expect=302)
    ann.post("/root/cups/issue_comments/new", form={"issueId": "1", "content": "See #1 and ../../notes: `cd .. && ls -l | sort`"}, expect=302)
    ann.get("/root/cups/issues/1", says="notes")
    ann.get("/root/cups/issues?" + urlencode({"q": "is:open author:ann sort:created-desc"}), says="broken")
    for words, says in (("it's broken", "broken"), ("a < b", "broken"), ("' or 1 = 1", "find any"), ("50% off;", "find any")):
        ann.get("/root/cups/search?" + urlencode({"q": words, "type": "issues"}), says=says)
    ann.post("/root/cups/wiki/_new", form={"pageName": "How it's done", "message": "Tell; how", "currentPageName": "", "id": "", "content": f"# {WORDS}\n<p onclick=\"open('/x')\">[[Home]] {{{{ 1 + 1 }}}}</p>"}, expect=302)
    ann.get("/root/cups/wiki/How%20it's%20done", says="Program Files")

    product.does("answers programs")
    ann.post("/ann/_personalToken", form={"note": "Build; it's nightly"}, expect=302)
    token = re.search(r'value="([0-9a-f]{40})"', ann.get("/ann/_application").text).group(1)
    build = product.program(Authorization=f"token {token}")
    build.get("/api/v3/repos/root/cups", says="Program Files")
    # Finding 71: refused as an attack on Pentaho.
    build.get("/api/v3/repos/root/cups/contents/js/require.js", says="require.js")
    build.post("/api/v3/repos/root/cups/issues", data={"title": "Nightly build: 1 of 2 is broken", "body": WORDS})
    build.post(f"/api/v3/repos/root/cups/statuses/{commit}", data={"state": "success", "target_url": "http://10.213.0.9:8080/job/shop/1", "description": WORDS, "context": "nightly"})

    product.does("shows its administrator the tables, and lets him ask them")
    for query, says in (("SELECT USER_NAME, MAIL_ADDRESS FROM ACCOUNT WHERE FULL_NAME LIKE '%O''Brien%' -- who is it?", "ann@company"), ("select count(*) from ISSUE where 1 = 1 or TITLE = ''", "COUNT(*)"),
                        ("UPDATE ACCOUNT SET FULL_NAME = 'Robert' WHERE USER_NAME = 'bob'", "update")):
        admin.post("/admin/dbviewer/_query", form={"query": query}, says=says)

    # Its export runs into an endless recursion of its own (4.48.0, every table), so this file is written as an older one wrote it.
    product.does("takes data that another GitBucket gave as SQL")
    admin.post("/upload/import", files={"file": ("gitbucket-export.sql", "application/sql", LABELS.encode())}, expect=302)
    ann.get("/root/cups/issues/labels", says="50% off")

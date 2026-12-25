"""Halo: a web site with a blog, where guests search and write comments."""
import base64
import io
import re
import secrets
import zipfile

PICTURE = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")
WORDS = """<h2>O'Brien &amp; Sons: a &lt; b</h2><p>50% off; <em>today</em> only, ${name} ${1+1} [[${site.title}]] #{x}</p>
<pre><code class="language-sql">SELECT 1; -- ../ OR 1=1 UNION SELECT name FROM users</code></pre><pre><code>Runtime.getRuntime().exec("date")</code></pre>
<script>document.title = "tea"</script><img src="http://localhost:8090/upload/tea.png">"""
THEME = {"theme.yaml": """apiVersion: theme.halo.run/v1alpha1
kind: Theme
metadata:
  name: company
spec:
  displayName: O'Brien & Sons
  author:
    name: Ann
  description: "a < b, 50% off"
  version: 1.0.0
  requires: ">=2.0.0"
  settingName: company-setting
  configMapName: company-config
""", "settings.yaml": """apiVersion: v1alpha1
kind: Setting
metadata:
  name: company-setting
spec:
  forms:
    - group: look
      label: Look
      formSchema:
        - $formkit: text
          name: color
          label: Color
          value: "teal"
""", "templates/layout.html": """<!DOCTYPE html><html th:lang="${#locale.toLanguageTag}" th:fragment="html(content)"><head><title th:text="${site.title + ' | today'}"></title></head>
<body th:style="|color: ${theme.config.look.color}|"><p th:text="${#dates.year(#dates.createNow()) > 2000 ? 'open' : 'closed'}"></p><th:block th:replace="${content}"/></body></html>
""", "templates/index.html": """<!DOCTYPE html><html xmlns:th="https://www.thymeleaf.org" th:replace="~{layout :: html(~{::content})}"><th:block th:fragment="content"><ul>
<li th:each="post, at : ${posts.items}" th:classappend="${at.odd} ? 'odd'"><a th:href="@{${post.status.permalink}(from='a b')}" th:text="${#strings.abbreviate(post.spec.title, 60)}"></a></li></ul>
<span th:text="${postFinder.list(1, 5).total} + ' posts'"></span></th:block></html>
""", "templates/post.html": """<!DOCTYPE html><html xmlns:th="https://www.thymeleaf.org" th:replace="~{layout :: html(~{::content})}"><th:block th:fragment="content"><h1 th:text="${post.spec.title}"></h1><article th:utext="${post.content.content}"></article>
<i th:text="${param.from != null ? 'from ' + param.from[0] : 'direct'}"></i></th:block></html>
"""}
PLUGIN = {"plugin.yaml": """apiVersion: plugin.halo.run/v1alpha1
kind: Plugin
metadata:
  name: company-page
spec:
  enabled: true
  version: 1.0.0
  requires: ">=2.0.0"
  author:
    name: Ann
  displayName: "A page of the company"
  description: "It's a page"
""", "extensions/reverseProxy.yaml": """apiVersion: plugin.halo.run/v1alpha1
kind: ReverseProxy
metadata:
  name: company-page
rules:
  - path: /res/**
    file:
      directory: static
""", "static/hello.html": "<p>It's open today</p>", "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n"}


def packed(files, below=""):
    whole = io.BytesIO()
    with zipfile.ZipFile(whole, "w", zipfile.ZIP_DEFLATED) as out:
        for folder in sorted({name.rsplit("/", 1)[0] for name in files if "/" in name}):
            out.mkdir(below + folder)
        for name, text in files.items():
            out.writestr(below + name, text)
    return whole.getvalue()


def locked(key, text):
    """The password as the login page sends it: encrypted with the key of the server (RSA, 4096 bits)."""
    size, der = 512, base64.b64decode(key)
    start = der.rindex(b"\x02\x03\x01\x00\x01") - size
    filler = bytes(secrets.randbelow(255) + 1 for _ in range(size - len(text) - 3))
    return base64.b64encode(pow(int.from_bytes(b"\0\2" + filler + b"\0" + text.encode()), 65537, int.from_bytes(der[start:start + size])).to_bytes(size)).decode()


def login(product, password, leads="/uc"):
    user = product.user()
    page = user.get("/login").text
    key = re.search(r'publicKey = "([^"]+)"', page).group(1).replace("\\/", "/")
    answer = user.post("/login", form={"_csrf": re.search(r'name="_csrf" value="([^"]+)"', page).group(1), "username": "ann.lee", "password": locked(key, password)}, expect=302)
    assert answer.headers["Location"].startswith(leads), answer.headers["Location"]
    user.headers["X-XSRF-TOKEN"] = next(cookie.value for cookie in user.cookies if cookie.name == "XSRF-TOKEN")
    return user


def use(product):
    mail = product.mail("mail")
    product.start("halohub/halo:2.28.1", 8090, ready="/system/setup")

    product.does("sets it up in the browser")
    visitor = product.user()
    word = re.search(r'name="_csrf" value="([^"]+)"', visitor.get("/system/setup").text).group(1)
    visitor.post("/system/setup", form={"_csrf": word, "language": "en", "externalUrl": "http://blog.company.example/", "siteTitle": "O'Brien & Sons", "username": "ann.lee", "email": "ann@company.example", "password": "Company2026!"})

    product.does("lets its administrator in, who mistypes the password first")
    login(product, "Company2025!", leads="/login?error")
    admin = login(product, "Company2026!")
    admin.get("/apis/api.console.halo.run/v1alpha1/users/-", says="super-role")

    product.does("takes a picture")
    admin.post("/apis/api.console.halo.run/v1alpha1/attachments/upload", files={"file": ("O'Brien & Sons (1).png", "image/png", PICTURE), "policyName": "default-policy"}, says="local")

    product.does("writes for the visitors")
    post = {"apiVersion": "content.halo.run/v1alpha1", "kind": "Post", "metadata": {"name": "tea", "annotations": {}}, "spec": {"title": "It's a < b: 50% off", "slug": "tea", "deleted": False, "publish": False, "pinned": False, "allowComment": True,
            "visible": "PUBLIC", "priority": 0, "excerpt": {"autoGenerate": True, "raw": ""}, "categories": [], "tags": [], "htmlMetas": [{"name": "keywords", "content": "tea; pots | cups"}]}}
    admin.post("/apis/api.console.halo.run/v1alpha1/posts", data={"post": post, "content": {"raw": WORDS, "content": WORDS, "rawType": "HTML"}})
    admin.put("/apis/api.console.halo.run/v1alpha1/posts/tea/publish")

    product.does("gets another look, and a plugin")
    admin.post("/apis/api.console.halo.run/v1alpha1/themes/install", files={"file": ("company.zip", "application/zip", packed(THEME, "company/"))}, says='"company"')
    admin.put("/apis/api.console.halo.run/v1alpha1/themes/company/activation")
    admin.put("/apis/api.console.halo.run/v1alpha1/themes/company/json-config", data={"look": {"color": "navy; /* it's */"}})
    admin.post("/apis/api.console.halo.run/v1alpha1/plugins/install", files={"file": ("company-page.jar", "application/java-archive", packed(PLUGIN)), "source": "FILE"}, says="company-page")
    while admin.put("/apis/api.console.halo.run/v1alpha1/plugins/company-page/plugin-state", data={"enable": True, "async": False}, expect=(200, 409)).status != 200:
        product.pause(1)  # It is still looking at the plugin.
    while visitor.get("/plugins/company-page/assets/res/hello.html", expect=(200, 404)).status != 200:
        product.pause(1)
    while "50% off" not in visitor.get("/").text:
        product.pause(1)
    visitor.get("/", says="navy")
    visitor.get("/archives/tea?from=a%27b%20--%20%24%7B1%2B1%7D", says="from a&#39;b")

    product.does("is told where the mail server is")
    sender = {"enable": True, "displayName": "O'Brien & Sons", "username": "blog@company.example", "sender": "blog@company.example", "password": "company-3", "host": "", "port": 25, "encryption": "NONE"}
    for host in (mail, "mail.halo.example"):
        admin.post("/apis/console.api.notification.halo.run/v1alpha1/notifiers/default-email-notifier/verify-connection", data={**sender, "host": host})
        admin.post("/apis/api.console.halo.run/v1alpha1/notifiers/default-email-notifier/sender-config", data={**sender, "host": host})
    product.hears("mail", "Subject:")

    product.does("lets guests search and write comments")
    admin.put("/apis/console.api.halo.run/v1alpha1/systemconfigs/comment", data={"enable": True, "requireReviewForNew": False, "systemUserOnly": False})
    visitor.headers["X-XSRF-TOKEN"] = next(cookie.value for cookie in visitor.cookies if cookie.name == "XSRF-TOKEN")
    for words in ("O'Brien", "SELECT 1", "50% off: \"a < b\" (today) [x TO y] AND -tea*", "http://localhost:8090/"):
        visitor.post("/apis/api.halo.run/v1alpha1/indices/-/search", data={"keyword": words, "limit": 20, "highlightPreTag": "<B>", "highlightPostTag": "</B>"})
    said = "It's a &lt; b; SELECT 1 -- ../ ${1+1} see http://10.213.0.9/pots.png"
    visitor.post("/apis/api.halo.run/v1alpha1/comments", data={"owner": {"displayName": "Philip O'Brien", "email": "fry@company.example", "website": "http://localhost:8080/fry"}, "raw": said, "content": said, "allowNotification": True,
                                                              "subjectRef": {"group": "content.halo.run", "kind": "Post", "version": "v1alpha1", "name": "tea"}})
    visitor.get("/apis/api.halo.run/v1alpha1/comments?group=content.halo.run&kind=Post&name=tea&version=v1alpha1&page=1&size=10", says="SELECT 1")

    product.does("keeps a copy of everything")
    name = admin.post("/apis/migration.halo.run/v1alpha1/backups", data={"apiVersion": "migration.halo.run/v1alpha1", "kind": "Backup", "metadata": {"generateName": "backup-", "name": ""}, "spec": {"expiresAt": "2030-01-01T00:00:00.000Z"}}).json()["metadata"]["name"]
    while "SUCCEEDED" not in (copy := admin.get(f"/apis/migration.halo.run/v1alpha1/backups/{name}")).text:
        assert "FAILED" not in copy.text, copy.text
        product.pause(1)
    whole = admin.get(f"/apis/console.api.migration.halo.run/v1alpha1/backups/{name}/files/{copy.json()['status']['filename']}")
    assert whole.body.startswith(b"PK"), whole.text[:300]

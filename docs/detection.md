# How the agent decides

**Languages:** English | [简体中文](detection.zh-CN.md)

The agent sits inside the JVM and watches the moments at which a program does something that matters: it starts another program, asks a database, opens a file or a connection, evaluates an expression, creates an object from data, loads code, or sends a page to a browser. At each of these moments it knows the exact text that is about to be used, before it is used.

This page is for whoever runs the agent. It explains how the agent comes to a decision, what an event says, and what you can do when it stops something that it should not.

## The four questions

There is one algorithm for every kind of operation. It asks four questions.

An example goes along with them. A page checks whether a machine answers, and runs `sh -c "ping -c 1 " + host`. Somebody sends `host=127.0.0.1; id`.

### 1. Who wrote each part of the text?

The agent cuts the text of the operation into parts and names an author for each.

| Author | How the agent knows |
|---|---|
| The program | The part stands in the code that is running, or in the program's configuration: environment variables, system properties, configuration files that it read by itself, Spring's settings. |
| The request | The part stands in what the client sent: parameters, path, headers, cookies, body, names of uploaded files. It counts too when the program decoded it, changed its case or took it out of a JSON or XML document. The same holds when the program took something out of it: a filter that removes tags or the word `union` makes `5 union select` of `5 un<b>ion sel<b>ect` and of `5 ununionion sel<b>ect`. In a query it also holds for what is left when the program cuts a text at a sign, as the ending off `5 union select.json`. What another server answered counts as well when the request had named that server. |
| Content | The operation was asked for by something that is being interpreted: a script, an expression, a stream of objects, a document or an archive. If the request brought that content, the request is the author. |
| Unknown | None of these. |

In the example `sh`, `-c` and `ping -c 1 ` belong to the program, and `127.0.0.1; id` belongs to the request.

The agent reads a document as the program does: a text in JSON, the text and the attributes of XML or HTML, a CDATA section, a line or a block in YAML, a field of a list. What it finds there is what the client wrote. The quotes and tags around it belong to the format, and those inside it are letters. So it does not matter in which format somebody sends a value or a script. The verdict is the same.

If a part could belong to the program or to somebody else, the program wins. The program would have used it anyway.

### 2. What did that part decide?

Most of what people send are values: a name, a number, a file name in the directory that the program chose. A value decides nothing, whatever characters it has. The agent reads the command, the query or the expression the way the shell, the database or the engine reads it, and looks at whether the part stays inside one value.

`127.0.0.1` would fill in a value. `; id` ends the command and starts a second one, so the request decided *the grammar of a command*. In a SQL statement `Anna` between quotes is a value, and `Anna' OR '1'='1` is not.

The agent does not search for dangerous words. A text that contains `Runtime.getRuntime().exec` may be stored, searched for and displayed.

### 3. May that author decide it?

This is the whole policy. Each line is also the name of a rule, the one you see in events and switch in the console.

| Rule | What was decided | May the request? | May content? |
|---|---|---|---|
| `start_program` | which program starts | no | no |
| `command_grammar` | the grammar of a command, or an option that runs code | no | no |
| `run_script` | a whole script that runs, or whole commands in one | no | no |
| `load_code` | where code is loaded from | no | no |
| `create_type` | a type that is only useful for an attack | no | no |
| `write_runnable` | a file that this server will run, such as a JSP | no | no |
| `deploy` | an application that this server will run, such as a WAR | no | no |
| `write_elsewhere` | a change outside the directory the program chose | no | no |
| `change_settings` | a setting of the framework itself, such as its class loader | no | no |
| `read_private` | a file that belongs to the operating system or keeps secrets, such as `/etc/passwd` or `WEB-INF/web.xml` | no | no |
| `read_elsewhere` | a read outside the directory the program chose | no | yes |
| `read_memory` | that the program writes down all that it has in memory, with the passwords and sessions of others. It counts for whoever asks for it, although nothing in the request says so | no | no |
| `connect_inside` | a connection to this machine, to the metadata of its hoster, or over another protocol than HTTP | no | yes |
| `connect_private` | a connection into the private network, where the client cannot go itself | no | yes |
| `write_code` | what a piece of code does | no | yes |
| `query_grammar` | the grammar of a query | no | yes |
| `mislead_check` | a page other than the one that a login takes it for, as in `/xxx/..;/admin/` | no | yes |
| `page_grammar` | what a browser runs in a page that this server sends, such as a `<script>` or an `onclick` | no | yes |
| `known_attack` | something that only attackers do | no | no |

The program may decide everything, and so may an author the agent cannot name: it blames nobody without evidence. When nobody can explain something grave, such as which program starts, the agent records it once for each place in the program. Content may do what documents and scripts are for, which is to read, to ask and to compute. It may not run programs or change the machine.

Filling in a value decides nothing, and neither does choosing how to compare, as in `>=` or `is not null`. A value may hold any sign, such as `O'Brien & Sons`, as long as the program quotes it for the shell or the database. The same holds when the program has a language for questions of its own and writes the query itself, as GeoServer does with `CQL_FILTER`: the agent then finds the client's comparisons behind the program's names.

People also write about databases, commands and servers, and the program may use the same words at that moment. Six things keep the two apart:

- **A single word decides nothing.** That holds for a word of a query with a bracket beside it, such as `id)`, and for the name of a program or an option in the middle of a sentence, as in "start it with -jar and wait". A value of its own does count, such as a form field `-jar`, and so does a list that the program hands over, such as `a.txt -delete`. Words that ask for nothing never count. Such are the words with which a statement is only built, as in `for update` or `insert into`, the description of a column, as in `name varchar(255)`, an order, a comparison with a place that the program fills in, as in `id = ?`, and questions such as `select 1` or `count(*)`. Neither does the first line of a script, such as `#!/bin/sh`, with which many of them begin.
- **What the program does anyway nobody has to answer for.** The agent remembers the statements, the commands and the connections in which nobody from outside decided anything. The program may do the same again while somebody's text holds a piece of it. A server whose address and port stand in the program's settings counts as one that it goes to, such as the machines in `reindex.remote.allowlist` of OpenSearch. The variables by which Kubernetes names every service in the neighbourhood, such as `REDIS_PORT=tcp://10.96.0.7:6379`, do not count, because nobody chose those for the program. Whoever also writes what to ask there, as in `http://10.96.0.7:9200/_cat`, still has to answer for it, as long as the agent sees for which page the program connects.
- **What somebody asked for is his, whoever else said a piece of it.** An administrator sends a script, a plan with the page `/api/v1/rotate-pdf`, or a file name. A stranger who had typed one command of the script, or only `localhost:8080`, cannot stop that. And a script that says `#!/bin/bash` in its first line chose that program itself.
- **One place in a text has to say all of it.** Somebody who mentions `localhost` here and `http://localhost:8081/health` there has not asked for `http://localhost:9200/_search`. A list of changes that says `git` in one sentence and `config` in another is no command `git config`.
- **A name only picks one of the tools that the program keeps in its own directory.** `/cgi-bin/report.sh` in an address starts a script that somebody has put on the server, and a push that changes `ci/build.sh` names a script that the build starts anyway. A client decides which program starts when he gives its whole path, or one with `../`.
- **A file is no text.** In a picture any two letters stand somewhere, so also `sh` and `id`. Of an upload that is no text the agent reads only letters that stand in a row, as the Unix tool `strings` does.

The path of a request is read twice: first by the login, then by the server that looks for the page. `mislead_check` stops a path that the two may read differently, because an ordinary client does not write one:

- a step `.` or `..`, encoded or not, and a control character
- an encoded letter or digit, as in `/%61dmin`
- a name that begins with two dots, as in `/..admin`
- a parameter without a name, as in `/admin;.js`, and one that makes the path end like a file that everybody may read, as in `/admin;x.css`

If a tool or a script of your own asks for such an address, write the path without them.

Two checks do not need the author.

- **Reflection.** Code that calls a method holds the method's name. If no code on the stack holds the name of the platform method that is about to run, some data chose it. The agent then treats the operation as decided by content. That is how it stops an engine or a gadget chain it has never heard of.
- **Known attacks.** A few texts are written by attackers and nobody else: a shell that is handed to another machine through `/dev/tcp`, a command that only puts itself together again, the domains of callback services such as `dnslog.cn`, a database address that runs a script from another machine. `known_attack` blocks them whoever seems to have written them.

### 4. Is it the ordinary use of a product?

Some products exist to do what would be an attack elsewhere: a database console sends the query you typed, and a job server runs the script you stored. So before the agent blocks, it asks whether somebody the product let in is using it the way it was built. In these cases it only **records**:

| Rules | Recorded, not blocked, when |
|---|---|
| `query_grammar`, `write_code`, `run_script`, `deploy` | a user who is logged in sends the **whole** query, script or application. The program may have filled in places that he left open, such as `${day}` or `{{day}}`, indented the script, written it anew or put a function around it. Of a shell script, whole commands are enough, because programs put lines of their own around them, such as `set -e` or `cd /srv/job7`. Of a script in JavaScript, Groovy, Python or Ruby, it is enough to send a whole statement or expression for a place that the program has for one, such as `mapping = …;`. A piece that breaks out of its place is blocked for everybody. |
| `query_grammar`, and scripts in a programming language | the agent cannot tell whether the client is logged in, and it sends the whole question. If the agent knows that nobody is logged in, it blocks. |
| `query_grammar` | the question stands in a template that a logged-in user sent, as in the preview of a wiki page. |
| `write_code`, `run_script` | a template came in an earlier request that was already answered, and its sender is not known to be logged out. Products keep the templates that people write, for mails and pages, and fill them in later for others. |
| `query_grammar` | a logged-in user looks for `jo*` in a directory. Anybody else could log in as `*` that way, so it is blocked. |
| `write_runnable` | a logged-in user edits a page and sends all of it, and the program's own code knows how the names of pages end. When the program puts a text into a page of its own, code in that text, such as `<% %>` or `${}`, is blocked. |
| `read_elsewhere`, `write_elsewhere` | the agent cannot tell whether the client is logged in, and it gives the **whole** path to an ordinary file. For a logged-in user that passes without a record, unless it puts code in place. Somebody who is known not to be logged in is blocked. A path with `../`, or a place of the operating system, is blocked for everybody. |
| `read_private` | a logged-in user reads by its whole path what the program itself wrote and keeps for itself. |
| `read_memory` | the client is in the same private network. For a user who is logged in it passes without a record, and so it does when the program writes its memory down by itself. |
| `connect_private` | a user is logged in. If the agent cannot tell, a client from outside may give the machine, as `geo-db` or `10.1.2.3`, and also a whole address with a name, as `http://geo-db:18080/x`. A whole address with a number, as `http://10.1.2.3/x`, is blocked. Somebody who is known not to be logged in may give only the *name* of a machine. A client in the same network may go there. |
| `connect_inside` | the request says only which server, and the program says what it asks there. If the request also writes the protocol or the path, or names the metadata address of a hoster, it is blocked. So is a client that the agent knows not to be logged in. A client on the same machine may name another service there with the whole address, as services do that register with each other. If the request shows that a proxy passed it on, or may have, it is blocked. |
| `start_program`, `load_code`, `read_private`, `connect_inside` | a logged-in user sent the value in an earlier request that was already answered. What administrators send and the program uses later is configuration. What a script or a template does is not: it is judged as if its author asked for it now. |
| `page_grammar` | a page of the same site sent the request, so somebody sees what he typed himself, as in the preview of an editor. [More about pages](#pages-that-go-to-a-browser) |

What a script does while it runs is judged by the same four questions. A script of a logged-in user may start programs, and the agent records it. That covers what stands in his script and nothing else. When a script of the product starts the program that a request names, the agent blocks it, also when the request holds a copy of that script.

Whoever may bring an application brings the files in it. When the server unpacks an archive that sets up an application of its own, the agent records that once, as `deploy`, and its pages and what lies in its `WEB-INF` pass without another record. The same holds for an extension: once the program runs code out of a file that a logged-in user sent, which is recorded, the pages that came with the same request pass too, as with a module of OpenMRS. An archive that only adds to an application that is there already, such as a theme, brings no pages: a `shell.jsp` in it is blocked.

Code in an archive belongs to whoever sent the archive. A plugin for Jenkins or Openfire is an archive with JARs in it. While the program unpacks it, the agent notes which files can be code: JARs and other archives, classes and native libraries, up to 1,024 for each request. When the program loads one of them later, that counts as if the client had sent just this file. It also holds for an archive within another archive, and for a file that the program has renamed or copied since. The agent records it once for each upload if the client is logged in, or if it cannot tell, and blocks it if it knows that nobody is logged in. A JAR that was in the same directory before is not blamed on anybody.

A program or a script that somebody sent is code, too. When the server starts it, the rule `run_script` says so, whatever the command looks like: recorded or blocked like the plugin above.

The agent knows a login from the servlet API (`getUserPrincipal`), Spring Security (with and without servlets), JAX-RS (`setSecurityContext`), Undertow, Vert.x Web, Quarkus, Micronaut Security, Apache Shiro, Sa-Token, pac4j (with servlets) and Sureness. It also knows these products, which have a login of their own: Camunda 7, CloudBeaver, DataEase, Dependency-Track, DolphinScheduler, Elasticsearch, GitBucket, Kestra, Keycloak, Metabase, Mirth Connect, Neo4j, OFBiz, Openfire, openHAB, OpenMRS, RocketMQ's dashboard, Solr, SonarQube, XWiki, XXL-JOB, and the management of WildFly, GlassFish and Payara. If your product has a login of its own that is not in this list, the agent reads *not known*, which is stricter than *logged in*. If such a product also runs Spring Security, perhaps only to protect its forms, that says that nobody has logged in. The agent believes it once it has let somebody in since the start. Before that, it believes it only of a request that shows no session, token or password, because no login could know who sent that. When Quarkus or Micronaut Security says that nobody has logged in, the agent always believes it only of such a request, because the program may have another login beside it. A client that the login does not know is a stranger, which is stricter still: a whole query or a whole path is blocked and not only recorded.

Many threads work for one request, and not each of them can ask the login. A request that shows the same session or the same login as another one, of which the program has just said that its sender is logged in, comes from the same person. Whatever opens a WebSocket is asked once, for all that comes through it.

A client that shows a secret from the program's settings counts as logged in, too. That is how a scheduler such as XXL-JOB proves itself to the machines that run its jobs. The secret has to be one that a machine made: at least 16 characters, with digits among the letters. Anybody can try out words, so a token such as `default_token` or `my-shop-2024` proves nothing, and those machines then refuse the scripts that they are sent. `openssl rand -hex 16` makes a good one.

**A form that another site sends does not count as the wish of whoever is logged in.** An attacker can have a page of his own send a form to your server from the browser of a logged-in person, and the browser may add the login. When the browser says that the form comes from another site (`Sec-Fetch-Site: cross-site`), the agent treats the client like somebody who is not logged in. What it would only record is then blocked, such as a whole script for a console. This holds for a `POST` that a plain form can send. It does not hold for JSON or for a request with a bearer token, so a front end at another address than its server goes on as before. A link counts as the wish of whoever follows it.

## Pages that go to a browser

A program that shows what somebody typed has to write `<` as `&lt;`. If it forgets that, a link can bring a script, and the script runs in the browser of whoever opens the link, with his login. This is called reflected cross-site scripting (XSS). `page_grammar` stops the page at that place. A client may fill in what a page says, and may not write what runs in it.

The agent reads the page as a browser does, while the program writes it.

- **Which requests.** Only what a link or a form can bring counts, because an attacker cannot make somebody else's browser send more than that: the path, the query, the fields of a form and the names of uploaded files. A JSON body, a header or a cookie does not count. The agent reads the page that answers a form, and any other page only if the path or the query holds something that a browser may run.
- **Which answers.** HTML, XHTML and SVG, and an answer without a type that begins with `<`. A page that the browser saves as a file is not read. The agent sees the pages that Tomcat, Jetty and Undertow send from the thread that serves the request.
- **What passes.** Everything that the page shows as text, so also a search for `<script>`. Markup that runs nothing, such as `<b>` or a link. A value within a script of the program, as long as it stays between its quotes. Where the program writes no quotes around it, a call without arguments such as `init()` passes too, because many pages hold such a call themselves and people search for it.
- **Editors of your own site.** Whoever writes a page looks at it before others do. When a page of the same site sent the request, the agent only records the finding. The browser says so in `Sec-Fetch-Site`, but only if your site has HTTPS. Without HTTPS the agent compares the host in `Origin` or `Referer` with the host that was asked for. If a proxy in front changes the host, let it pass the old one on in `X-Forwarded-Host`, or the preview of an editor may be blocked.

## Outside an HTTP request

Programs work without being asked: they start, run jobs and read queues. Six things hold there.

**Work that somebody asked for is still found.** Many servers hand a request to other threads, and many do not use servlets at all. The agent keeps the last messages that arrived at the sockets of the process, for up to ten minutes and within a fixed amount of memory. When a thread starts a program, opens a connection, asks a database, loads code or uses an unusual file, the agent compares the operation with these messages. If one of them decided it, the finding belongs to that request, with its address and its login. What the program had done before anybody asked, or for somebody who may ask for it, is its own habit and is not blamed on a client that names it later. Whoever changes a query and runs it again sent an older version of it before, and that older version is not blamed for the new one.

**A script may be stored first and run later.** One request saves the script of a job, and another one runs it. When a script or a template runs, the agent therefore also looks through the messages that came before. The script belongs to whoever sent it, and what it does is judged by his login. It may have changed since: people try a script in the browser and put it into a file with a line more or less. When most of the script and its order are the same, it still counts as his. It may have come in a ZIP archive, also in one within another. The agent opens such an archive only when a script runs that no message explains.

**When several people sent the same text, the one who asked for the most answers for it.** If the agent would block because of him, it first looks whether somebody who is logged in wrote the same. A saved piece of a query, an address or a path only has to be the same text. In a script she must also have written what stands around it, so whoever fills in a place in her script answers for that himself.

**A page takes more than its name.** Visitors name `/shop/index.jsp` all day, and just then the server may unpack a new version of the shop. When a thread that serves nobody writes a page, the agent blames only somebody who sent a file, the content of the page, its place on the disk, or the whole name of an application such as `shop.war`. When the page comes out of an archive, it belongs to whoever sent that archive. If nobody did, somebody put it there by hand, and nothing is recorded.

**Content is judged as always.** An object stream from a queue may not start a program either.

**What blocks without a request is your setting.** `outside_request` is `block` by default. With `log`, findings that no request belongs to are recorded and let through. The code is [`OutsideRequest`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/OutsideRequest.java).

| Findings without a request | `outside_request=block` | `outside_request=log` |
|---|---|---|
| `known_attack`, `create_type`, `base64_avx512_tail_underflow`, `request_jwt_verification_failure` | blocked | blocked |
| all others | blocked | recorded |

A finding that has a request may block whatever this setting says. `request_default_credential` never blocks by itself, with a request or without.

Two parties can set it, and the finding blocks only when both allow it. One is the cloud, with `config.hardening.outside_request` in the assigned policy (the Protection page of the console). The other is the host, with the top-level `outside_request` of the control file, or at the start of the JVM the [agent argument, system property or environment variable](agent.md#configuration-keys). A policy rule with the action `block` does not override `log`.

## Reading an event

This is the event of a request that asks for `/etc/passwd` in the header `X-File`, from the [contract examples](../java-agent/contracts/agent-daemon/README.md), without its timestamp and most of its request:

```json
{"kind": "detection", "hook": "readfile", "algorithm": "read_private", "action": "block",
 "message": "The request (header x-file) decided a file that belongs to the operating system or keeps secrets, with \"/etc/passwd\" in \"/etc/passwd\".",
 "request": {"method": "GET", "uri": "/app/files", "remote_addr": "203.0.113.7"},
 "details": {"decision_basis": "request", "parameter": "x-file", "path": "/etc/passwd", "decided": "/etc/passwd"}}
```

- **`message`** is the whole reason in one sentence: who decided what, with which text, in which operation.
- **`algorithm`** is the rule, which says what was decided.
- **`decision_basis`** says who decided it (table below).
- **`parameter`** is the field that brought the text: the name of a parameter, a cookie or a header, or `path`, `query`, `body`.
- **`decided`** is the part that made the decision. The operation itself stands next to it as `command`, `query`, `path`, `className`, `property`, `expression`, `host`, `url` or `page`. Of a page the event holds only the place around that part, with up to 200 characters on each side.
- **`action`** is `block` when the operation was stopped. `monitor` means it would have been stopped in block mode. `log` means it was let through: ordinary use of a product, a setting, or a policy.

| `decision_basis` | Who decided |
|---|---|
| `request` | The client wrote the deciding part. |
| `script`, `expression`, `objects`, `document`, `archive` | Content of that kind asked for the operation. |
| `reflection` | No code names the method, and the agent does not know which content chose it. |
| `known_attack` | The author is not known. The text is an attack whoever wrote it. |
| `unexplained` | The author is not known, and neither the program's code nor its settings speak of it. That is only recorded, once for each place in the program, and worth a look. It is blocked when the client sent more than the agent keeps, because the rest may hold the explanation. |
| `policy_regex` | One of your own patterns matched. |

If the request has a body, the event shows less, because a body may hold anything. The message is then `Rule <id> matched a request that has a body; its operands are withheld`. The details keep `decision_basis`, the one field that decided (`input_field` and `input_value`), and the length of the operation (`operand`, as in `command, 23 chars`). The value of a field with a name such as `password` is not shown.

Before an event is written, the agent removes the values of credential headers and parameters, and the user names and passwords in URLs.

**To explain an alarm**, ask three things. Is `decided` something your users should be able to choose? If not, the program has a hole, and `parameter` and `uri` say where it is. If yes, is the user logged in, and does the agent know that? If the program builds this text by itself, the agent did not recognise its author: please report it with the event.

## Letting something through

From narrow to wide:

1. **A rule in your policy.** In the console, add a rule with the action `ignore` or `log` for one address, one value or one application.
2. **Findings without a request.** Set `outside_request` to `log`.
3. **One rule.** Switch it off on the Protection page or in the [control file](agent.md#operating-modes), with `"algorithms": {"connect_inside": false}`.
4. **Everything.** The mode `monitor` records and stops nothing.

Old rule names still work. The [registry](../java-agent/rules/registry.json) lists for every rule which old names it replaces. The new rules are wider than the old ones, so an old `ignore` or an old switch now covers the whole new rule: `"sql_userinput": false` switches off all of `query_grammar`. Look through your old exceptions after the update.

## Rules about single products

For some holes the four questions have no answer, because the program does exactly what it was written to do. Each has a rule of its own.

| Rule | Finds |
|---|---|
| `request_default_jwt_secret` | a token that somebody else signed with a secret published in the source of HugeGraph (CVE-2024-43441), Dubbo Admin or Nacos. For Nacos it is only recorded, because its servers may share the secret. |
| `request_jwt_verification_failure` | DataEase goes on with a request after it rejected the request's token (CVE-2025-49001). |
| `request_internal_identity` | a client that calls itself `Nacos-Server` on the pages of users and settings (CVE-2021-29441). |
| `known_vulnerability` | a request that only an attack on one published vulnerability sends. The event names both the vulnerability and the product. They are listed below. |
| `request_remote_job_submission` | a job for Spark's REST server or Hadoop YARN from somebody without the servlet role that you name. |
| `request_default_credential` | a login with a password that a product is delivered with. Recorded only. |

`known_vulnerability` knows these requests. None of them is part of the ordinary use of any version, so the rule needs no setting.

| Product | What the request has |
|---|---|
| Artifactory | the user `access-admin` with its first password, sent through a proxy as if from the same machine (CVE-2019-9733) |
| ColdFusion | the administration behind two slashes (CVE-2023-29298), or a login there with an empty password (CVE-2013-0625, CVE-2013-0632) |
| Confluence | the parameter that opens the installation again (CVE-2023-22515), the page that restores a backup without a login (CVE-2023-22518), or the user that the extension Questions for Confluence brings along (CVE-2022-26138) |
| Crowd | an upload to the page for plug-ins that asks for no login (CVE-2019-11580) |
| GeoServer | something in front of the name of a service (CVE-2026-129243) |
| Ivanti EPMM | an older address of its interface that asks for no login (CVE-2023-35078, CVE-2023-35082) |
| JBoss | another method than `GET` and `POST` for its consoles (CVE-2010-0738, CVE-2010-1428) |
| PaperCut | a part of an administrator's page, called through a page that is open to everybody (CVE-2026-81578) |
| Pentaho | the name of a script at the end of an address of its interface (CVE-2022-43939, CVE-2021-31602) |
| ServiceDesk Plus | a program instead of a list of people (CVE-2021-44077) |
| SolarWinds Web Help Desk | the user in its own code (CVE-2024-28987), or the word that opens closed functions (CVE-2025-40536) |
| Solr | the page of a key behind another address (CVE-2024-45216) |
| Sophos Firewall | a control character in the name of a member of its JSON (CVE-2022-1040) |
| Struts 1, N-central | a field of a form that reaches into the object that reads uploads (CVE-2006-1547, CVE-2016-1181, CVE-2016-1182, CVE-2026-86218) |
| TeamCity | `/RPC2` at the end of an address of its interface (CVE-2023-42793) |

For the job rule, name the role on the JVM of the Spark REST server or of the ResourceManager, with `-Dohmyrasp.spark.submitRole=submitter` or `-Dohmyrasp.yarn.submitRole=submitter`. The agent then asks the servlet container whether the client has this role. Without the property, with a wildcard, or if the container cannot answer, the rule stays silent.

## Optional rules

What is on by default stops an operation at once, and all of it together may take a busy server at most 2.5 times the processor time that it needs without the agent. The [regression](development/regression.md) checks that with pages that do next to nothing. What takes longer, or what only some people want, is off until a policy names it.

- **`request_scanner`** looks for the names of scanners in the `User-Agent` header. That takes next to no time.
- **`response_dataLeak`** reads up to 64 KiB of an HTML, JSON or XML answer on Tomcat, Jetty and Undertow, and looks for Chinese identity card numbers (18 digits with a valid checksum), Chinese mobile numbers and payment card numbers (with a valid Luhn digit). The event names only the kind. An answer of 64 KiB takes about a third of a millisecond longer.
- **`sql_regex` and `eval_regex`** look for your own patterns in queries and in evaluated code. Each query and each piece of code takes as much longer as your patterns do.
- **Declarative rules** compare the operation, the stack and the request with conditions of yours. They arrive in the control file (`custom_rules`) or in a policy, log by default, and need no restart.
- **`*_semantic_decision`** asks a [decision model](decision-model.md) about what the rules let pass. In block mode the program waits for the answer, by default for up to 1.5 seconds. In monitor mode it waits only until the daemon has taken the question, and the daemon records the answer later.

The agent asks your own rules about everything that it lets pass itself, also when it recorded a finding.

## Request bodies

The agent never reads a body itself. It keeps what the program reads, so the program finds its body unchanged, and a body that nobody reads is not looked at.

- It keeps the first 4 million characters of a text body (form, JSON, XML, plain text) and the first 64 KiB of a binary one. Of an upload with several parts it keeps every field whole and the first 16 KiB of each file.
- It unpacks a compressed body, and compressed or Base64 text within a body, up to 1 MiB each.
- What the program decrypts belongs to the request when the client sent the encrypted text.
- A form or a JSON document is also taken apart into its names and values.
- Parameters are looked at when the program asks for them.
- When the request ends, the kept bytes are overwritten.

For servers without servlets and for other threads, the agent works from the bytes that arrived at the socket, as described [above](#outside-an-http-request). It sees them after Java has decrypted them. If a native library does the encryption, such as OpenSSL under Netty, it sees only what a servlet container hands on.

## What a block does

The agent throws an exception out of the call that it stops, so the operation does not happen. In a servlet request it first asks the server to redirect the client to `/rasp/blocked`. What the client sees depends on the server and on the program: a redirect, an error page, or whatever the program makes of an exception. If the program catches the exception and goes on, every later operation is judged again. If the request itself was refused, the program gets nothing more from that request.

A page that is refused ends before the text that would run. If nothing of it has left the server yet, Tomcat sends its error page with the status 500, and Jetty and Undertow send the redirect. If the beginning is already with the browser, the connection closes in the middle of the page.

## Repairs

Two defects sit in code that no request can be blamed for. The agent handles them on its own.

### Elasticsearch LZ4 transport block isolation (CVE-2026-82303)

In block mode the agent changes how `Lz4TransportDecompressor.decodeBlock` calls its decoder on each Elasticsearch node. If the input lies in a larger buffer, only the declared block is copied out and decoded, and the decoder has to use exactly that many bytes. Otherwise the read fails with an I/O error. In the modes `monitor` and `off` nothing changes. The copy costs some memory and time. The permanent fix is the vendor's release. [Elastic security advisory](https://discuss.elastic.co/t/391840) · [Upstream transport fix](https://github.com/elastic/elasticsearch/pull/161345)

### Base64 AVX-512 tail-underflow guard (CVE-2026-114938)

On x86-64 processors with AVX-512, some input makes `java.util.Base64` write outside its buffer. The agent looks at each decode before it starts, and `base64_avx512_tail_underflow` blocks input of that shape: at least 65 bytes, 1 to 3 bytes beyond a multiple of 64, 1 or 2 padding characters, valid characters only, and not the MIME decoder. It blocks with a request or without. The event holds lengths and never the input. The check is in [`KnownBugHookModule`](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/asm/KnownBugHookModule.java).

## Known limitations

- **A whole path to an ordinary file passes when the agent cannot read the program's login.** `file=/srv/shop/conf/app.properties` is then read and recorded. The agent blocks `../`, places of the operating system, keys, what an application hides in `WEB-INF`, and code that is written to such a path. Many programs pass whole paths back and forth, so a whole path alone proves nothing.
- **A value that means something only to the program passes.** Examples are the number of somebody else's order, or a price. No operation of the platform shows that it was wrong.
- **Only a script that the request itself brings is stopped in a page.** A text that was stored earlier and is shown later passes, because nothing in the request says who wrote it, and mail, wikis and editors keep markup on purpose. A page that its own script puts together in the browser never passes the server. The agent also does not see the pages of servers on Netty, on which Vert.x and most programs with WebFlux run, and pages that the program compresses itself or writes from another thread. [More](../java-agent/docs/VULNERABILITIES.md#script)
- **Without HTTPS the browser does not say which site sent a form.** The agent then takes the form for the wish of whoever is logged in.
- **Text that the agent cannot follow has no author.** If a program builds a text from single characters or from a table of its own, the agent does not blame the request. The reflection check and `known_attack` still hold.
- **A program that changes a text before it writes it into a query can hide an injection.** The agent recognises what is left when the program takes out tags or signs, or cuts the text at a sign. It does not when something was taken out of one item of a list, as of the second in `ids=3,5 o<b>r 1=1,7`. It does not when the program takes out a word that stood beside another one, as `script` in `5 orscript id is not null`, or cuts in the middle of a word. In a script, an expression or a template it finds only longer pieces that are still whole, so somebody who puts a tag into every word of his code hides it from the agent when the program takes tags out before it runs the code. A client who sends a megabyte of values made for this also uses up the time that the agent spends on this search for one request. When the database fills in the values itself, as in a prepared statement, no text can change the query.
- **A proxy on the same machine has to say for whom it asks.** With `X-Forwarded-For` the agent knows that a client is from outside. Without it, a client of such a proxy looks nearer than it is.
- **The agent keeps the first four megabytes of a request.** When a client sent more, the agent does not know the rest. It then blocks what nobody can explain and what is dangerous whoever wrote it, such as a started program or a whole script. It does not block an SQL statement that nobody can explain, because programs bring those all the time. Limit the size of a request in the server.
- **After a start, a text can stop something that the program does for the first time.** The agent has to see a statement, a command, a script or a connection once before it knows that the program does this anyway. If somebody sends a text with `where 1=1` or `localhost:5432` before that, and the program takes the same words from a mapper file or a table, the agent blocks the operation. The word `localhost` alone does so only while its sender is being served and is known not to be logged in. The same happens to a script in a file when a message is exactly one of its commands, or names a script that it starts as `ci/build.sh`, with nothing in front and nothing behind. It does not happen to a script that stands in a file which the program read when it started and which nobody has changed since, as Jenkins keeps its jobs. It works again as soon as the program has done the same for somebody else or by itself. Words from the program's own code and addresses from its settings never cause this.
- **A query made of saved pieces needs a login that the agent can read.** Metabase, for one, lets people save `state = 'open' and size < 5` as a snippet and write only its name into a query. In the query that runs, the agent finds a piece that somebody sent, and an injection looks the same. It blocks the query unless it knows that the client who asked is logged in.
- **Half a statement stays blocked, also for people who are logged in.** CloudBeaver has a box above each table in which people type a condition such as `price > 3 and name like '%tea%'`, and puts it behind `WHERE` in a statement of its own. Nothing in that statement tells such a condition from an injected one. Whole statements from its SQL editor are only recorded, and filters that people click together pass. If your people need the box, add a rule for `query_grammar` with the action `log` for that one address, `/api/gql`, as described in [Letting something through](#letting-something-through).
- **A stored script loses its sender after ten minutes.** The same happens after a restart, after about a thousand newer messages, and when it came in an archive that is no ZIP. Then the agent takes the script for the program's own. It records what the script does while a request is served, and nothing when a timer runs it. A place that a client fills in is still judged.
- **A page that a job fetches later is not tied to whoever named its address.** When a client gives the program an address such as `http://203.0.113.9/a.jsp`, and a thread that serves nobody downloads the page and saves it as `a.jsp`, the agent knows only the name, and that is not enough there. It does block an application such as `a.war`, and everything that is saved while the request is served.
- **Code out of an archive can lose its sender.** The agent follows a file while the program unpacks, renames or copies it. That fails when another thread unpacks the archive from memory, and when the program gives the file a new name while it unpacks, copies it byte by byte or packs it anew. Then nobody has sent the new file, and loading it leaves no event. The same holds for a class that the program makes from memory. If the class loader has no file for such a class, though, the class cannot start a program.
- **Old build agents of Jenkins ask the controller for its files.** When a plugin needs a library on a build agent from before August 2024, that agent fetches the JAR from the controller by its path. That is the operation of CVE-2024-43044, so `read_private` blocks it. Give the build agents a newer `agent.jar`. Jenkins itself does not support the old ones any more.
- **Code that already runs in the JVM can get around the agent.** The agent stops an attack before it brings code of its own. Such code shares the memory of the JVM with the agent, so it can call the agent's classes, or change their fields by reflection. No public method turns off an agent that runs, but the agent is no sandbox.
- **The JVM's class path comes before the agent JAR.** The JVM appends a `-javaagent` JAR to the end of the application class path and loads its entry class by name. Whoever controls the class path or the options of the JVM can replace or disable the agent, also a locked one. See [which JAR to attach](agent.md#which-jar-to-attach).
- **A piece of a script beside the script counts by itself.** An editor that sends all of a script and also the piece that somebody has selected in it, such as `round(price)` out of `Math.round(price)`, is refused, although the script alone is only recorded. A client could otherwise hide what it puts into a script of the program behind a copy of the whole.
- **A place that the program marked in a reader moves.** The agent looks at a script before an engine reads it. When the script comes in a `Reader` or an `InputStream` of the platform, the agent reads ahead and goes back. If the program had marked a place in it before that and calls `reset()` after the engine has run, it comes to where the engine began.
- **What goes around Java's own methods is not seen.** A native library, the foreign function API and `sun.misc.Unsafe` reach the operating system by themselves. The agent knows three libraries that start programs that way: NuProcess, jnr-posix and pty4j. It does not judge connections over Unix domain sockets and SCTP.
- **Java 6 and 7 are not supported.** The agent prints a line and the JVM runs without protection.
- **Real attacks that are not stopped yet** are listed in [Known vulnerabilities](../java-agent/docs/VULNERABILITIES.md#what-should-be-stopped-and-is-not), each with its request. The same page says for every kind of vulnerability what the agent cannot do. The attacks that a script cannot set up stand in the Vulhub ledger under [setup boundaries](development/vulhub-coverage.md#setup-boundaries).

## How this is checked

- [`VULNERABILITIES.md`](../java-agent/docs/VULNERABILITIES.md) starts from all known vulnerabilities in Java programs. For each kind it says what stops it, and names an attack and an ordinary look-alike that a test runs. For each one that is used in real attacks it says what the agent does.
- [`RULE-CASES.md`](../java-agent/docs/RULE-CASES.md) lists attacks and harmless twins for every rule. A probe runs each of them in a real JVM with the packaged agent.
- The [Vulhub ledger](development/vulhub-coverage.md) lists real applications that are attacked twice, without the agent and with it.
- [`DETECTION-COVERAGE.md`](../java-agent/docs/DETECTION-COVERAGE.md) counts hooks and scripts, and [`HOOK-TARGETS.md`](../java-agent/docs/HOOK-TARGETS.md) names the classes and methods the agent watches in each library.
- [`acceptance/benign`](../java-agent/acceptance/benign/replay.sh) and the [`benign-app-replay`](../java-agent/probes/benign-app-replay/check.py) probe send ordinary traffic through applications in block mode, where nothing may be stopped.

The algorithm is a module of its own without dependencies, [`java-agent/core`](../java-agent/core/). Start with [`Judge`](../java-agent/core/src/main/java/io/ohmyrasp/agent/core/Judge.java) and [`Choice`](../java-agent/core/src/main/java/io/ohmyrasp/agent/core/Choice.java).

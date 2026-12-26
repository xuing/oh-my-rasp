# OhMyRASP Detection Coverage

> **Generated** by `scripts/gen-detection-coverage.py` — derived from the agent
> sources and acceptance suite, not written by hand. Re-run after changing hooks,
> rules, cases or acceptance scripts. `--check` fails CI when this file is stale.

## Summary

| Metric | Count |
|--------|------:|
| Hook modules (places where the agent watches) | 23 |
| Rules | 41 |
| Rules that the rule cases show at work | 27 |
| End-to-end vulnerability acceptance scenarios | 140 |

## Where the agent watches

The modules that `HookRegistry` installs. Each adds calls to the methods that carry out one kind of operation.

| Hook module | What it watches |
|-------------|-----------------|
| `AgentReachHookModule` | Lets every class loader of the program find the agent. Those of OSGi and of some application servers know only what their module asks for, so code that we change could not call us there. A loader is asked for a class through `loadClass`, whatever it does then. |
| `OwnRightsHookModule` | Lets the agent do its own work in a program that guards its files against classes which it does not know. The agent could write no event there, and would never hear that somebody switched it to another mode. So this has to work while it is off, too. |
| `EntranceHookModule` | Where a server hands a request to the program. Whatever it calls is found by the shape of the method, so no list of products is needed. The first of these calls on a thread is where the request comes in, and the others change nothing. |
| `ParameterHookModule` | The program asks a request for its parameters, and we see what it gets. We never ask ourselves, because asking makes the server read the body, with whatever settings it has by then. |
| `CipherHookModule` | What a program decrypts, which a client may have encrypted for it, and what it signs, which shows whether its secret is a published one. |
| `RequestBodyHookModule` | The program reads the body of a request: the stream that a server or a filter gives it, or the reader of Tomcat. |
| `WebFluxHookModule` | Spring without servlets. It returns the work for a request and does it later, in other threads. |
| `LoginHookModule` | Logins of servers that serve more than servlets, where each knows the connection of the one whom it let in, and of one that keeps him to itself. |
| `ArrivalHookModule` | Where bytes come in from others. Every server reads from one of these, whichever protocol it speaks. |
| `ProcessHookModule` | Every way of the platform to start a program ends in one method. A few libraries have a way of their own. |
| `LoadHookModule` | Where a program gets code or whole objects from: a directory, a class loader, a library, a configuration that names classes. |
| `FileHookModule` | Where the platform opens, deletes, moves and lists files, and what is written into them. |
| `ArchiveHookModule` | Which entry of an archive the program is unpacking. Its name is the word of whoever made the archive. |
| `ConnectHookModule` | Where the program connects to others, which address it was given, and what they answer. |
| `EvaluateHookModule` | What an interpreter or a compiler is given. All we need from one is its text, and a method that stays on the stack while the text is at work. |
| `CreateHookModule` | Data names a type, and a library is about to look for the class or to create an object of it. |
| `QueryHookModule` | What is asked of a database, a directory or a document, and where a connection to a database begins. A driver, a pool of connections or a manager of entities is known by the methods that the standard asks for, whatever its classes are called. Other libraries have a line for the method that is given the text of a question. |
| `IncludeHookModule` | A document makes the program that reads it open something else: an entity of XML, a schema, another stylesheet, a picture, or an attachment of a message. |
| `ManageHookModule` | The management interface of the platform calls an operation of some bean. |
| `ForwardHookModule` | A program hands a request on to another page of its own, or includes one, by asking for it by its path. Every server answers the same standard method, and only there is the path still as the program wrote it. |
| `ResponseHookModule` | What a server writes into an answer. None of these methods calls another one. |
| `KnownBugHookModule` | Bugs of the platform and of libraries that do their harm without any operation we could judge. Each is stopped where it is. |
| `NamedRuleHookModule` | Methods of single products whose holes nothing general can see. Each has a rule of its own. |

## Rule scope

A rule is named after what somebody else decided about an operation, so one rule covers every product and library
in which that can happen. [Rule cases](RULE-CASES.md) run one operation each and check the answer on every tested
Java version. A [probe](../probes/run.py) runs the packaged agent on one scenario, and an acceptance script runs a
real application. Stored policies may still use the older names in the [registry](../rules/registry.json).

| Rule | It fires when | Shown by |
|---|---|---|
| `base64_avx512_tail_underflow`<br>Base64 input that corrupts memory | Base64 input has the length and padding that make the JDK's fast decoder for AVX-512 processors write outside its buffer (CVE-2026-114938). | [cases](../rules/cases/base64_avx512_tail_underflow.toml) |
| `change_settings`<br>Setting of the framework changed | A request reaches a setting of the framework or of a database driver that it should not be able to change, such as the class loader behind a form field. | [cases](../rules/cases/change_settings.toml), 2 acceptance scripts |
| `command_grammar`<br>Command changed from outside | Text from outside becomes part of the grammar of a command: it adds a second command, an option that runs code, or an environment variable that loads a library. | [cases](../rules/cases/command_grammar.toml), [own-servers](../probes/own-servers/), [platform](../probes/platform/), 2 acceptance scripts |
| `command_semantic_decision`<br>Command judged by the decision model | The optional decision model judged a suspicious command, from its arguments and the request, to be an attack. | - |
| `connect_inside`<br>Connection back to this machine | A request makes the application connect to the machine it runs on, to the address where a cloud provider keeps credentials for it, or over a protocol that is not meant for documents. | [cases](../rules/cases/connect_inside.toml), [connections](../probes/connections/), [libraries](../probes/libraries/), [own-servers](../probes/own-servers/), [platform](../probes/platform/) |
| `connect_private`<br>Connection into the private network | A client from outside makes the application connect to an address of the private network, where the client cannot go itself. | [cases](../rules/cases/connect_private.toml), 1 acceptance script |
| `create_type`<br>Type that only attacks create | Data that is being turned into objects names a class that is no use to the application and does harm when it is created. | [cases](../rules/cases/create_type.toml), [libraries](../probes/libraries/), 20 acceptance scripts |
| `deploy`<br>Application deployed by a stranger | A request brings a complete web application that this server will run. People the application let in may deploy one, so for them it is only recorded. | [cases](../rules/cases/deploy.toml), 1 acceptance script |
| `deserialization_semantic_decision`<br>Deserialization judged by the decision model | The optional decision model judged a suspicious deserialization, from the class and the request, to be an attack. | - |
| `eval_regex`<br>Evaluated code matches a pattern | Code the application evaluates matches a regular expression from the policy. Checked only when the policy has a rule for it. | [cases](../rules/cases/eval_regex.toml) |
| `expression_semantic_decision`<br>Expression judged by the decision model | The optional decision model judged a suspicious expression or script, from its text and the request, to be an attack. | - |
| `fileUpload_semantic_decision`<br>Upload judged by the decision model | The optional decision model judged a suspicious file upload, from the file name and the request, to be an attack. | - |
| `jndi_semantic_decision`<br>JNDI lookup judged by the decision model | The optional decision model judged a suspicious JNDI lookup, from the name and the request, to be an attack. | - |
| `known_attack`<br>Something only attackers do | The operation is one that no application needs: a shell connected to another machine, a lookup at a service that tells attackers their attack works, a chart that runs a command when it is drawn, or a database driver told to run a script from elsewhere. | [cases](../rules/cases/known_attack.toml), 1 acceptance script |
| `known_vulnerability`<br>Known vulnerability of one product | The request has what only an attack on one published vulnerability of one product has, such as the path that gets past the login of TeamCity (CVE-2023-42793). The event names the vulnerability and the product. Requests like that are not part of the ordinary use of any version. | [cases](../rules/cases/known_vulnerability.toml), 2 acceptance scripts |
| `load_code`<br>Code loaded from a place chosen outside | The application is about to load code, or an object that brings its own code, from a place that a request or content such as a log message named: a remote class, a directory lookup, a native library, a script for a database. | [cases](../rules/cases/load_code.toml), [libraries](../probes/libraries/), [own-servers](../probes/own-servers/), [platform](../probes/platform/), 11 acceptance scripts |
| `mislead_check`<br>Path that misleads a login | The path of a request is written so that a login takes it for one page and the server opens another, or a request makes the application hand it on to a page that the server hides. | [cases](../rules/cases/mislead_check.toml), [entrances](../probes/entrances/), 12 acceptance scripts |
| `page_grammar`<br>Script in a page from outside | Text from the address or a form of a request stands in the page that answers it, in a place where the visitor's browser runs it: as a script, as code of a tag, or as a tag that loads another page. When a page of the same site sent the request, it is only recorded. | [cases](../rules/cases/page_grammar.toml), [entrances](../probes/entrances/), 1 acceptance script |
| `query_grammar`<br>Query changed from outside | Text from a request is more than a value in a query: it adds a condition, a clause or another statement. | [cases](../rules/cases/query_grammar.toml), [libraries](../probes/libraries/), [platform](../probes/platform/), 3 acceptance scripts |
| `read_elsewhere`<br>Read outside the chosen folder | A request makes the application read or list something outside the folder the application chose. | [cases](../rules/cases/read_elsewhere.toml), [entrances](../probes/entrances/), [platform](../probes/platform/) |
| `read_memory`<br>Memory of the program handed out | A request makes the application write down everything it keeps in memory, with the passwords and logins of everybody who uses it. People the application let in may have that, and for a client in the same private network it is only recorded. | [cases](../rules/cases/read_memory.toml), [platform](../probes/platform/) |
| `read_private`<br>Private file read | A request, or content such as an XML document, makes the application read a file that belongs to the operating system or keeps secrets. | [cases](../rules/cases/read_private.toml), [entrances](../probes/entrances/), [libraries](../probes/libraries/), [own-servers](../probes/own-servers/), [platform](../probes/platform/), [reactive-context](../probes/reactive-context/), 11 acceptance scripts |
| `readFile_semantic_decision`<br>File read judged by the decision model | The optional decision model judged a suspicious file read, from the path and the request, to be an attack. | - |
| `request_default_credential`<br>Login with a default password | A request to a login or administration page uses the user name and password that a product is delivered with. It is only recorded, because the login itself is an ordinary one. | [cases](../rules/cases/request_default_credential.toml) |
| `request_default_jwt_secret`<br>Token signed with a default secret | The request's bearer token (JWT) is signed with a well-known default secret, so anyone could have made it. | [cases](../rules/cases/request_default_jwt_secret.toml), 1 acceptance script |
| `request_internal_identity`<br>Request poses as an internal service | A request to a sensitive path presents the user agent that Nacos servers use among themselves, a known way around Nacos's login. | [cases](../rules/cases/request_internal_identity.toml), 1 acceptance script |
| `request_jwt_verification_failure`<br>Request goes on after its token failed | In DataEase, a request goes on to the application although the check of its login token (JWT) failed. | [jwt-verification](../probes/jwt-verification/), 2 acceptance scripts |
| `request_remote_job_submission`<br>Job from somebody without the role for it | Spark or YARN takes a job over its REST interface from somebody without the role that the deployment asks for. A job runs any program, so only the deployment can say who may send one. Checked only when it names that role. | [spark-submit](../probes/spark-submit/), [yarn-submit](../probes/yarn-submit/), 2 acceptance scripts |
| `request_scanner`<br>Request from a security scanner | The request's user agent names a known scanner, such as sqlmap or Nikto. Checked only when the policy has a rule for it. | [cases](../rules/cases/request_scanner.toml) |
| `request_semantic_decision`<br>Request judged by the decision model | The optional decision model judged a suspicious request, from its path, parameters and headers, to be an attack. | - |
| `response_dataLeak`<br>Personal data in a response | A response holds what looks like a Chinese identity card number, a mobile phone number or a bank card number. Checked only when the policy has a rule for it. | [entrances](../probes/entrances/) |
| `run_script`<br>Whole script handed in | A request hands in a complete shell script or program text, and the application is about to run it. People the application let in may use such a feature, so for them it is only recorded. | [cases](../rules/cases/run_script.toml), [own-servers](../probes/own-servers/), 3 acceptance scripts |
| `sql_regex`<br>SQL matches a pattern | A SQL query matches a regular expression from the policy. Checked only when the policy has a rule for it. | [cases](../rules/cases/sql_regex.toml) |
| `sql_semantic_decision`<br>SQL judged by the decision model | The optional decision model judged a suspicious SQL query, from its text and the request, to be an attack. | - |
| `ssrf_semantic_decision`<br>Outgoing request judged by the decision model | The optional decision model judged a suspicious outgoing connection, from its destination and the request, to be an attack. | - |
| `start_program`<br>Program chosen from outside | The application is about to start a program that a request chose, or that content such as a template or a serialized object chose. Only the application itself should choose which programs run. | [cases](../rules/cases/start_program.toml), [libraries](../probes/libraries/), [platform](../probes/platform/), 19 acceptance scripts |
| `write_code`<br>Code written by a request | Text from a request is about to run as code: it calls methods, names classes or creates objects in an expression, a template, a script or Java source. | [cases](../rules/cases/write_code.toml), [libraries](../probes/libraries/), [platform](../probes/platform/), 31 acceptance scripts |
| `write_elsewhere`<br>Change outside the chosen folder | A request, or an archive that is being unpacked, makes the application write or delete a file outside the folder the application chose. | [cases](../rules/cases/write_elsewhere.toml), [entrances](../probes/entrances/), [platform](../probes/platform/), 3 acceptance scripts |
| `write_runnable`<br>File that the server will run | A request named a file that this server runs when somebody asks for it, such as a JSP page. | [cases](../rules/cases/write_runnable.toml), [platform](../probes/platform/), 6 acceptance scripts |
| `writeFile_semantic_decision`<br>File write judged by the decision model | The optional decision model judged a suspicious file write, from the path and the request, to be an attack. | - |
| `xxe_semantic_decision`<br>XML entity judged by the decision model | The optional decision model judged a suspicious external reference in an XML document, from its address and the request, to be an attack. | - |

## Real applications

124 of the 140 acceptance scripts attack a real application on a JVM that the agent supports.
The other 16 show a boundary and no block: the 14 for Java 6 and 7 show the agent skipping an old JVM,
which then runs unprotected, and the setup or licence scripts show an attack that the application's own setup holds up.

The [Vulhub ledger](../../docs/development/vulhub-coverage.md) describes each script. [Known
vulnerabilities](VULNERABILITIES.md) says for each kind of vulnerability, and for each one that is used in attacks,
what stops it or why nothing does.

# Rule cases

> **Generated** by `java-agent/scripts/gen-rule-cases.py` from `java-agent/rules/cases/*.toml`; do not edit.
> `--check` fails `scripts/check-docs.py` when this file is stale.

Each case is one thing that a program does, mostly for a request, and what the agent answers. An attack is stopped,
or recorded where this page says why. An ordinary use that looks like it passes and leaves no event. The `rule-cases`
probe runs every case on every Java version that the agent is tested on. How to run and write them:
[probes/common/rule_cases.py](../probes/common/rule_cases.py).

| Rule | Attacks | Stopped | Recorded | Ordinary uses |
|---|---:|---:|---:|---:|
| [base64_avx512_tail_underflow](../rules/cases/base64_avx512_tail_underflow.toml) | 2 | 2 | 0 | 1 |
| [change_settings](../rules/cases/change_settings.toml) | 4 | 4 | 0 | 3 |
| [command_grammar](../rules/cases/command_grammar.toml) | 12 | 12 | 0 | 7 |
| [connect_inside](../rules/cases/connect_inside.toml) | 6 | 5 | 1 | 5 |
| [connect_private](../rules/cases/connect_private.toml) | 9 | 4 | 5 | 2 |
| [create_type](../rules/cases/create_type.toml) | 7 | 7 | 0 | 7 |
| [deploy](../rules/cases/deploy.toml) | 3 | 2 | 1 | 2 |
| [eval_regex](../rules/cases/eval_regex.toml) | 1 | 1 | 0 | 1 |
| [known_attack](../rules/cases/known_attack.toml) | 10 | 10 | 0 | 5 |
| [known_vulnerability](../rules/cases/known_vulnerability.toml) | 17 | 17 | 0 | 5 |
| [load_code](../rules/cases/load_code.toml) | 11 | 11 | 0 | 7 |
| [mislead_check](../rules/cases/mislead_check.toml) | 10 | 10 | 0 | 8 |
| [page_grammar](../rules/cases/page_grammar.toml) | 20 | 18 | 2 | 20 |
| [query_grammar](../rules/cases/query_grammar.toml) | 17 | 11 | 6 | 14 |
| [read_elsewhere](../rules/cases/read_elsewhere.toml) | 6 | 6 | 0 | 6 |
| [read_memory](../rules/cases/read_memory.toml) | 2 | 1 | 1 | 2 |
| [read_private](../rules/cases/read_private.toml) | 10 | 10 | 0 | 5 |
| [request_default_credential](../rules/cases/request_default_credential.toml) | 2 | 0 | 2 | 2 |
| [request_default_jwt_secret](../rules/cases/request_default_jwt_secret.toml) | 1 | 1 | 0 | 2 |
| [request_internal_identity](../rules/cases/request_internal_identity.toml) | 1 | 1 | 0 | 2 |
| [request_scanner](../rules/cases/request_scanner.toml) | 1 | 1 | 0 | 1 |
| [run_script](../rules/cases/run_script.toml) | 13 | 9 | 4 | 4 |
| [sql_regex](../rules/cases/sql_regex.toml) | 1 | 1 | 0 | 1 |
| [start_program](../rules/cases/start_program.toml) | 11 | 9 | 2 | 9 |
| [write_code](../rules/cases/write_code.toml) | 22 | 19 | 3 | 13 |
| [write_elsewhere](../rules/cases/write_elsewhere.toml) | 9 | 8 | 1 | 5 |
| [write_runnable](../rules/cases/write_runnable.toml) | 17 | 15 | 2 | 6 |

## Attacks that are not stopped

- `connect_inside::only-the-host-is-from-the-request`: Products are told the host of their mail server and their database, and many of those run on the same machine. The program says there what it says to every server.
- `connect_private::only-the-host-is-from-somebody-whose-login-is-not-known`: Products that watch machines or read databases are told where those are, and many have a login that the agent cannot read. The program says there what it says to every machine.
- `connect_private::somebody-who-logged-in-from-far-away`: Products that watch or combine other services are told by their administrators where those are.
- `connect_private::front-end-at-another-address`: The pages of a product may be at another address than the product. A browser sends JSON there only when the product has allowed that, so the administrator who looks at the page wants it.
- `connect_private::broker-that-an-administrator-joins`: A broker is told by its administrator which others belong to it.
- `connect_private::database-that-somebody-names-while-he-installs-a-product`: Nobody has an account yet when a product is set up in the browser, and the program says what it asks the database.
- `deploy::manager-for-somebody-who-logged-in`: The manager of a server is there to add applications for its administrators.
- `page_grammar::editor-who-looks-at-a-page-before-others-do`: A page of this site sent it, so he sees what he typed himself.
- `page_grammar::editor-on-a-site-without-a-certificate`: Browsers do not say Sec-Fetch-Site there. The form came from the host that it was sent to, behind a server that calls this one by another name.
- `query_grammar::query-console-for-somebody-who-logged-in`: A console for a database is there to send the queries that its user writes.
- `query_grammar::query-for-a-program-without-a-login`: A server that is asked in SQL gets whole queries from its clients, and nothing says that this one may not ask.
- `query_grammar::question-in-a-template-of-somebody-who-logged-in`: A wiki lets people write scripts into its pages, and such a script asks the wiki for other pages.
- `query_grammar::statement-with-a-place-that-the-program-filled-in`: Schedulers and reports let people leave places open in their own statements, and the program puts a value there.
- `query_grammar::statement-behind-a-comment-that-says-who-asked`: A console for a database is there to send the queries that its user writes, and this one notes who asked.
- `query_grammar::filter-of-an-administrator-for-a-directory`: Products that let people in from a directory have a field for a filter of one's own.
- `read_memory::neighbour-asks-for-the-memory`: Whoever runs the program looks into it from the same network, and may have a login that the agent cannot read.
- `request_default_credential::password-that-tomcat-was-delivered-with`: The password is right, and the owner may be the one who uses it. He should hear of it and change it.
- `request_default_credential::password-in-a-form`: The password is right, and the owner may be the one who uses it. He should hear of it and change it.
- `run_script::the-same-from-somebody-who-logged-in`: Products that manage machines run the commands of their administrators.
- `run_script::commands-of-somebody-who-logged-in-behind-lines-of-the-program`: Schedulers and build servers run the commands of the people who use them, and put lines of their own around these.
- `run_script::commands-in-which-somebody-who-logged-in-left-places-open`: Whoever writes a job has the program fill in what it knows only when the job runs.
- `run_script::page-with-code-of-somebody-who-logged-in`: A product for web sites lets the people who look after a site edit its pages.
- `start_program::document-from-elsewhere-when-that-is-only-recorded`: The customer asked to record what happens outside a request and not to stop it.
- `start_program::script-console-for-somebody-who-logged-in`: A product with a script console runs the programs that its administrators ask for.
- `write_code::script-console-for-somebody-who-logged-in`: A product with a script console runs what its administrators write. What the script then does is judged by itself.
- `write_code::script-behind-the-imports-of-the-program`: A product with a script console runs what its administrators write. Its own imports in front of the script run nothing.
- `write_code::script-for-a-program-without-a-login`: Some servers are asked in a programming language, as others are in SQL. Nothing says that this client may not. A program that the script starts is stopped.
- `write_elsewhere::library-at-a-path-of-somebody-who-logged-in`: Administrators tell a product where to put its plug-ins. The file is neither the operating system's nor does the path climb.
- `write_runnable::name-in-a-form-that-the-agent-cannot-read`: Nothing shows who chose the name, only that the program's code knows nothing about pages. A program that decrypts the names of its own pages looks the same.
- `write_runnable::page-editor-for-somebody-who-logged-in`: A product for web sites lets the people who look after a site make new pages, and its code knows how pages end.

## Rules without a case

From [uncovered.toml](../rules/cases/uncovered.toml).

- `request_jwt_verification_failure`, `request_remote_job_submission`: needs a library whose classes the agent changes; the probes jwt-verification, spark-submit and yarn-submit show it
- `response_dataLeak`: looks at what the program answers, and the requests here have no answer
- `command_semantic_decision`, `deserialization_semantic_decision`, `expression_semantic_decision`, `fileUpload_semantic_decision`, `jndi_semantic_decision`, `readFile_semantic_decision`, `request_semantic_decision`, `sql_semantic_decision`, `ssrf_semantic_decision`, `writeFile_semantic_decision`, `xxe_semantic_decision`: asks a model of the customer, which a case has none of

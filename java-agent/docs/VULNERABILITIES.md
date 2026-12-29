# Known vulnerabilities in Java programs, and what the agent does

> **Generated** by `java-agent/vulnerabilities/cards.py` from `cards.toml`, `cells.tsv` and `exploited.tsv` in that directory; do not edit.

A script reads the public databases and lists every known vulnerability that is about Java: 37,416 on 2026-12-26. For 3,096 of them an exploit is public, and 324 have been used in real attacks, according to the American agency CISA. [How the list is made](../vulnerabilities/README.md) also says how to look up one of them.

Each vulnerability has two labels: the mistake that caused it, and the operation in which it ends, such as a program that is started. The agent stands in the JVM and sees operations. So the vulnerabilities that end in the same operation have one answer, and that answer is a card. A card says why this kind of vulnerability happens, what stops it, why that holds for a product that nobody has heard of, what ordinary programs do that looks the same, and which tests show both.

The agent asks one question: who wrote the part of the text that decided what happens? The program, which is the Java application, may decide everything about its own operations. A client, which is whoever sends it something, may fill in values. [How the agent decides](../../docs/detection.md) explains this from the beginning, with all rules and with what is only recorded for people who are logged in.

## Overview

13 cards rest on that principle and hold 14,748 of the 37,416 vulnerabilities. For the others no principle is known that would tell the attack from ordinary work, and the card says why. That a card has a principle does not mean that each of its vulnerabilities is stopped: every card also says what it cannot do.

| Card | Rests on the principle | Known | Public exploit | Exploited |
|---|---|---:|---:|---:|
| [Text from a request runs as a script in somebody's browser](#script) | yes | 4,411 | 381 | 6 |
| [Text runs as code in the JVM](#code) | yes | 1,918 | 333 | 53 |
| [A file is read](#read) | yes | 1,675 | 344 | 33 |
| [A query asks for something else](#query) | yes | 1,651 | 383 | 5 |
| [A file is written, uploaded or deleted](#write) | yes | 1,248 | 240 | 34 |
| [Objects are built from data](#objects) | yes | 1,062 | 154 | 50 |
| [A program is started](#program) | yes | 813 | 153 | 28 |
| [An XML document loads something](#document) | yes | 793 | 80 | 10 |
| [The server connects where a client sends it](#address) | yes | 764 | 63 | 9 |
| [The login and the program read one path in two ways](#misread) | yes | 235 | 21 | 18 |
| [Data reaches a setting](#settings) | yes | 63 | 7 | 3 |
| [Another site sends a request in somebody's name](#forged) | yes | 62 | 11 | 1 |
| [A look-up fetches code](#lookup) | yes | 53 | 15 | 7 |
| [The source does not say what is wrong](#undisclosed) | no | 6,074 | 143 | 0 |
| [Nobody checks who asks, or what he may do](#who) | no | 6,042 | 292 | 39 |
| [A secret lies open](#secret) | no | 3,109 | 177 | 7 |
| [A stored text, or the page itself, brings a script into somebody's browser](#stored-script) | no | 2,356 | 51 | 6 |
| [Work without end](#work) | no | 2,184 | 69 | 1 |
| [Another site uses somebody's browser](#led-elsewhere) | no | 1,433 | 84 | 2 |
| [A secret can be guessed or computed](#cryptography) | no | 447 | 10 | 0 |
| [Not in a server](#outside) | no | 423 | 48 | 12 |
| [A memory error below Java](#native) | no | 230 | 23 | 0 |
| [Text breaks out of a log, a header, a mail or a table](#format) | no | 211 | 11 | 0 |
| [Something changes between the check and the use](#race) | no | 143 | 2 | 0 |
| [The program itself is hostile](#hostile) | no | 16 | 1 | 0 |

## What should be stopped and is not

No attack is known at the moment that a card promises to stop and the agent lets through. [Please report one](https://github.com/xuing/oh-my-rasp/issues) when you find it. What the cards do not promise stands in each of them under "What is not stopped".

## The cards

<a id="program"></a>

### A program is started

813 known, 28 exploited. Causes: text in a system command (629), not disclosed (81), permission not checked (63), identity not proven (23), data changes a setting (9), not sorted (5), check and use disagree (3).

**Why it happens.** The application runs a command of the operating system and puts text from a request into it. Or an expression, a template or a stream of objects calls the method that starts programs. A shell reads `;`, `|` and `$(...)` in that text as grammar, and many programs take options that run another program, as `git --upload-pack` does.

**What one has to know.** The finished list of arguments right before the program starts, the variables that are set for it, and the text of a script that was written a moment ago. Where an argument ends for the operating system, which is at a zero. What the client sent. Which methods are running, and which names of methods they hold.

**What stops it.** The application itself says which command runs and how it is put together. Everybody else may fill in values. The agent reads the command as the shell or the interpreter reads it. It refuses the command when a part from outside names the program to start, ends the command and begins another, adds an option that runs code, or sets a variable that loads a library. There is a second check that needs no text: code that calls a method holds the name of that method. When none of the running code holds the name of the method that starts programs, data chose it, be it an expression, a template or a stream of objects. That is refused, too.

**Why this holds for an unknown product.** Whichever library a program uses, the platform starts programs in one method, and the agent stands there. A few libraries call the operating system themselves, and the agent has a line for each of them that it knows. Who wrote which part of a command can be told without knowing the product.

**What ordinary programs do.** A page that checks a connection and runs `ping -c 1` with the address from a form. A tool that a request picks from the program's own list. A text about commands that becomes an argument. A server for jobs that runs the script an administrator has stored.

**What is not stopped.**

- People whom the program let in may run whole scripts where the product offers that. The agent records it and does not stop it.
- A program that is uploaded like any other file and that the product later starts by itself, in its own words, was not chosen by anybody else (Zoho ServiceDesk Plus, CVE-2021-44077).
- A library with native code of its own that the agent has no line for starts programs unseen. It knows NuProcess, with which Bitbucket runs Git, jnr-posix, with which JRuby starts programs, and pty4j, which opens terminals.

**Shown for attacks**, rules `command_grammar`, `run_script`, `start_program`: [`command_grammar::address-goes-on-with-a-command`](../rules/cases/command_grammar.toml), [`command_grammar::value-is-an-option-that-starts-a-program`](../rules/cases/command_grammar.toml), [`start_program::parameter-names-the-program`](../rules/cases/start_program.toml), [`start_program::call-in-bytes-names-the-program`](../rules/cases/start_program.toml), [`SurroundingsTest.belowJavaATextEndsAtAZero`](../agents/java21/src/test/java/io/ohmyrasp/agent/observe/SurroundingsTest.java), [`run_script::parameter-is-the-script`](../rules/cases/run_script.toml), [`rocketmq/java8.sh`](../acceptance/vulhub/rocketmq/java8.sh), [`jimureport/java17.sh`](../acceptance/vulhub/jimureport/java17.sh), [`JudgeTest.Named.anExpressionLanguageThatStartsAProgramIsStopped`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java).

**Shown for ordinary programs**: [`command_grammar::benign-address`](../rules/cases/command_grammar.toml), [`command_grammar::benign-semicolon-that-stays-in-quotes`](../rules/cases/command_grammar.toml), [`start_program::benign-choice-among-the-programs-own-tools`](../rules/cases/start_program.toml), [`run_script::the-same-from-somebody-who-logged-in`](../rules/cases/run_script.toml) (only recorded), [`JudgeTest.Named.codeThatNamesTheCallMayMakeIt`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java), [tests of hadoop-common](../corpus/ordinary/hadoop-common.jsonl.gz).

<a id="code"></a>

### Text runs as code in the JVM

1,918 known, 53 exploited. Causes: text run as code (986), not disclosed (575), permission not checked (212), identity not proven (82), data changes a setting (24), check and use disagree (24), weak cryptography (9), not sorted (6).

**Why it happens.** The program hands text to an engine for expressions, templates or scripts, or to a compiler, and a piece of that text comes from a request: a header, the name of a parameter, a step of the path, an error message that is evaluated once more. The engine does what the text says, and most engines reach every class of the JVM.

**What one has to know.** The text right before the engine gets it, and the kind of its language. Which parts of it the client wrote, and whether the program let him in. For what the code does afterwards: the operation itself, and that an expression or a script is running.

**What stops it.** To name a property, to compare it or to fill in a text is data. A call, a new object, a type or an assignment is a program, and only the program may write one. The agent cuts the text into the words and signs of its language, and refuses it when a part from outside writes one of these. What it overlooks here is judged a second time when the code does something. An expression that starts a program, loads a class or writes a file has chosen that operation, and the cards about these operations hold for it.

**Why this holds for an unknown product.** The languages differ in little that matters here: calls, objects and assignments look alike in almost all of them. The agent has a line for each engine that it knows, and knows of each whether it undoes `\u0027` before it looks for the end of a text. It does not see how an unknown engine reads its text. What the text then does ends in the same methods of the platform as always, and no running code holds their names.

**What ordinary programs do.** A table that is sorted by `user.address.city`. A filter such as `age > 18`. A comment that a template shows. A console for scripts in which a logged-in administrator types.

**What is not stopped.**

- Some servers are asked in a programming language, and many products have a login that the agent cannot read. A whole script from such a client is recorded and not stopped. ServiceNow was attacked in this way (CVE-2024-4879, CVE-2024-5217).
- A small language that only one product speaks is not read. In CrushFTP the text `<INCLUDE>users/MainUsers/groups.XML</INCLUDE>` puts one of the product's own files into the answer (CVE-2024-4040).

**Shown for attacks**, rules `start_program`, `write_code`: [`write_code::expression-in-a-header`](../rules/cases/write_code.toml), [`write_code::quote-that-is-written-as-a-number`](../rules/cases/write_code.toml), [`write_code::condition-in-a-path-that-calls-a-method`](../rules/cases/write_code.toml), [`write_code::path-of-a-change-in-json`](../rules/cases/write_code.toml), [`write_code::text-that-becomes-part-of-a-template`](../rules/cases/write_code.toml), [`write_code::source-of-a-class`](../rules/cases/write_code.toml), [`struts2/s2045-java8.sh`](../acceptance/vulhub/struts2/s2045-java8.sh), [`spring/gateway-java8.sh`](../acceptance/vulhub/spring/gateway-java8.sh), [`nexus/10199-java8.sh`](../acceptance/vulhub/nexus/10199-java8.sh), [`JudgeTest.Named.codeMadeWhileTheProgramRanIsStopped`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java).

**Shown for ordinary programs**: [`write_code::benign-name-of-a-property`](../rules/cases/write_code.toml), [`write_code::benign-value-in-quotes`](../rules/cases/write_code.toml), [`write_code::benign-text-in-a-template`](../rules/cases/write_code.toml), [`write_code::benign-class-that-the-program-compiles`](../rules/cases/write_code.toml), [`write_code::benign-letter-that-is-written-as-a-number`](../rules/cases/write_code.toml), [`write_code::benign-condition-in-a-path`](../rules/cases/write_code.toml), [`write_code::script-console-for-somebody-who-logged-in`](../rules/cases/write_code.toml) (only recorded), [`JudgeTest.Code.theRequestMayNameAPropertyOrCompareOne`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java), [tests of halo](../corpus/ordinary/halo.jsonl.gz).

<a id="objects"></a>

### Objects are built from data

1,062 known, 50 exploited. Causes: object rebuilt from data (1,051), identity not proven (5), check and use disagree (3), permission not checked (3).

**Why it happens.** A reader for objects builds whatever types the data names: Java's own serialization, XStream, fastjson, SnakeYAML, Hessian and many more. Some types of the platform and of common libraries do something while they are built, compared or put into a table. An attacker lines them up so that the last one starts a program or loads code.

**What one has to know.** The name of the type before an object of it is built. That a stream of objects is being read, and who sent it. For what follows: the operation itself, and the names of methods that the running code holds.

**What stops it.** Two checks stand behind each other. The first is a list of types that attacks are made of and that no ordinary message contains, such as `TemplatesImpl`. Data may not name them. The second needs no list. Whatever the chain of objects does in the end, no code asked for it: none of the running methods holds the name of the method that is called. So the data chose the operation, and data may not start a program, load code or change a file.

**Why this holds for an unknown product.** The list helps against chains of known types, and it grows old. The second check looks at how a call came about. It holds for a chain and for a product that nobody has seen.

**What ordinary programs do.** Sessions, messages in a cluster, caches and remote calls are streams of objects, too. Documents in JSON, YAML and XML name types of the program itself. Exceptions travel in such streams with all that hangs on them.

**What is not stopped.**

- A chain of unknown types that does its harm without such an operation is not seen, for example one that changes a login or fills the memory.
- Some readers are not watched when they look for a type: Axis, Flash messages (AMF) and WDDX. There only the second check holds.

**Shown for attacks**, rules `create_type`, `start_program`: [`create_type::object-stream-with-compiled-templates`](../rules/cases/create_type.toml), [`create_type::json-with-a-row-set`](../rules/cases/create_type.toml), [`create_type::yaml-with-a-script-engine`](../rules/cases/create_type.toml), [`tomcat/24813-java8.sh`](../acceptance/vulhub/tomcat/24813-java8.sh), [`xstream/21351-java8.sh`](../acceptance/vulhub/xstream/21351-java8.sh), [`activemq/46604-java11.sh`](../acceptance/vulhub/activemq/46604-java11.sh), [`JudgeTest.Named.anObjectStreamThatStartsAProgramIsStopped`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java).

**Shown for ordinary programs**: [`create_type::benign-object-stream-with-a-number`](../rules/cases/create_type.toml), [`create_type::benign-json-with-a-type`](../rules/cases/create_type.toml), [`create_type::benign-remote-calls-of-the-program`](../rules/cases/create_type.toml), [`create_type::benign-object-stream-with-an-exception-that-chains-begin-with`](../rules/cases/create_type.toml), [`JudgeTest.Named.aFrameworkMayFindTheProgramsMethodByReflection`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java).

<a id="lookup"></a>

### A look-up fetches code

53 known, 7 exploited. Causes: text run as code (48), check and use disagree (2), identity not proven (2), permission not checked (1).

**Why it happens.** The program looks something up in a directory, and the name comes from a request or from a text that is only logged. A name such as `ldap://...` or `rmi://...` leads to another machine, and what that one answers may be an object that brings its own code.

**What one has to know.** The name right before the look-up, and who wrote which part of it.

**What stops it.** Only the program says where code and whole objects come from. A name within the program's own directory is a value, and anybody may choose one. A name that leads to a machine somebody else named is refused, also for people who are logged in. The same holds for class loaders, native libraries and configurations of beans that are loaded from an address.

**Why this holds for an unknown product.** The look-up is a service of the platform, and every library that offers one uses it. The agent sees the name at the moment of its use. Whatever was written around it to hide it, as in `${lower:j}ndi`, has been resolved by then.

**What ordinary programs do.** `java:comp/env/jdbc/shop` with the name of the database from a form. A text with an address in it that is logged. The address of the company's directory that an administrator has set.

**What is not stopped.**

- What a logged-in person has set in an earlier request counts as the setting of the program. A look-up that uses it is recorded and not stopped.
- The agent remembers messages for ten minutes. An address that the program has kept for longer has no author any more. A look-up that uses it is recorded when a client is served whom the program did not let in, and otherwise passes.

**Shown for attacks**, rules `load_code`: [`load_code::parameter-names-a-directory`](../rules/cases/load_code.toml), [`load_code::header-that-is-logged`](../rules/cases/load_code.toml), [`load_code::header-that-hides-the-word`](../rules/cases/load_code.toml), [`load_code::class-loader-for-an-address-of-the-request`](../rules/cases/load_code.toml), [`log4j/solr-java8.sh`](../acceptance/vulhub/log4j/solr-java8.sh), [`weblogic/21839-java8.sh`](../acceptance/vulhub/weblogic/21839-java8.sh).

**Shown for ordinary programs**: [`load_code::benign-name-in-the-programs-directory`](../rules/cases/load_code.toml), [`load_code::benign-text-with-an-address-that-is-logged`](../rules/cases/load_code.toml), [`load_code::benign-class-loader-of-the-program`](../rules/cases/load_code.toml), [tests of camel](../corpus/ordinary/camel.jsonl.gz).

<a id="query"></a>

### A query asks for something else

1,651 known, 5 exploited. Causes: text in a database query (1,503), text in a directory or XML query (98), permission not checked (21), identity not proven (11), not disclosed (8), not sorted (7), check and use disagree (3).

**Why it happens.** The program puts text from a request between the quotes of a query. A quote, a bracket or the beginning of a comment in that text ends the value, and the database reads the rest as a part of the question.

**What one has to know.** The finished query right before the database gets it, the language it is written in, and which part of it the client sent.

**What stops it.** Whoever asks may fill in a value and nothing else. The agent cuts the query into the words and signs of its language, and looks whether the part from outside stays within one value. `Ann` stays there, and `Ann' OR '1'='1` does not. It does not look for dangerous words. When the added part tells the database to run or to load code, the event is called `load_code`.

**Why this holds for an unknown product.** The drivers of all databases have the same interfaces, which the platform asks for, so the agent also watches a driver that nobody has heard of. The same is true for directories and for XPath. A database with an interface of its own needs a line in the agent. Cassandra, Neo4j and the scripts of MongoDB have one.

**What ordinary programs do.** `O'Brien` with the quote doubled. A text about SQL in a comment. The name of the column to sort by. A console in which a logged-in administrator types whole queries, which the agent records.

**What is not stopped.**

- A filter for MongoDB that is built from a JSON document of the client, with `$ne` in it, is not a text. The agent does not look at it.
- A whole query from a client whose login the agent cannot read is recorded and not stopped, because many products have a console for queries. What the query does to the machine is judged once more: the class that `SYSCS_EXPORT_QUERY` of Derby writes for PaperCut is refused (CVE-2026-82078). A database on another machine does such things where no agent is.
- A value may name something that the client should not see, such as another column or another table. The question keeps its form then.

**Shown for attacks**, rules `query_grammar`: [`query_grammar::name-that-closes-its-quote`](../rules/cases/query_grammar.toml), [`query_grammar::filter-that-closes-a-literal`](../rules/cases/query_grammar.toml), [`query_grammar::name-in-an-xml-query`](../rules/cases/query_grammar.toml), [`skywalking/java8.sh`](../acceptance/vulhub/skywalking/java8.sh), [`geoserver/25157-java17.sh`](../acceptance/vulhub/geoserver/25157-java17.sh), [`JudgeTest.Queries.otherQueryLanguagesFollowTheSameRule`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java).

**Shown for ordinary programs**: [`query_grammar::benign-name-with-a-quote-that-the-program-doubles`](../rules/cases/query_grammar.toml), [`query_grammar::benign-text-about-queries`](../rules/cases/query_grammar.toml), [`query_grammar::benign-column-to-sort-by`](../rules/cases/query_grammar.toml), [`query_grammar::query-console-for-somebody-who-logged-in`](../rules/cases/query_grammar.toml) (only recorded), [`JudgeTest.Queries.ordinaryValuesAreValues`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java), [tests of geoserver](../corpus/ordinary/geoserver.jsonl.gz), [tests of dolphinscheduler](../corpus/ordinary/dolphinscheduler.jsonl.gz).

<a id="document"></a>

### An XML document loads something

793 known, 10 exploited. Causes: XML that loads something (793).

**Why it happens.** XML lets a document name a file or an address, and the parser puts what it finds there into the text. Parsers do so unless the program forbids it.

**What one has to know.** What the reference names, where the document itself lies, and who sent the document.

**What stops it.** A document from outside may describe itself and nothing else. The agent refuses every reference in it that leads to a file or to another machine. A document of the program's own may be split into files that lie beside each other. It may not reach for files of the operating system.

**Why this holds for an unknown product.** Almost every Java program reads XML with the parser of the platform or with Xerces, from which that parser was made. Both open what a document names at the same place, and the agent stands there.

**What ordinary programs do.** A page that names its type definition at `www.w3.org`. An entity that stands for a text inside the document. A configuration that is split into files.

**What is not stopped.**

- A type definition at an ordinary public address is fetched, because many documents name one. An attacker learns from it that the server read his document. The files that the definition names are refused.
- The agent remembers for ten minutes who sent a document. When a stored one is read later, only files of the operating system are refused (GeoServer, CVE-2026-120705).

**Shown for attacks**, rules `read_elsewhere`, `read_private`: [`read_private::entity-of-a-document-in-the-body`](../rules/cases/read_private.toml), [`read_private::entity-of-a-document-from-elsewhere`](../rules/cases/read_private.toml), [`read_elsewhere::entity-on-another-server`](../rules/cases/read_elsewhere.toml), [`apache-cxf/java8.sh`](../acceptance/vulhub/apache-cxf/java8.sh), [`solr/xxe-java8.sh`](../acceptance/vulhub/solr/xxe-java8.sh), [`JudgeTest.Documents.aDocumentTheRequestSentMayNotReachForAnything`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java).

**Shown for ordinary programs**: [`read_private::benign-entity-inside-the-document`](../rules/cases/read_private.toml), [`read_elsewhere::benign-definition-at-its-public-address`](../rules/cases/read_elsewhere.toml), [`read_private::benign-definition-of-the-programs-own-document`](../rules/cases/read_private.toml), [`JudgeTest.Documents.theProgramsOwnDocumentsMayBeSplitIntoFiles`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java).

<a id="address"></a>

### The server connects where a client sends it

764 known, 9 exploited. Causes: data picks an address (670), permission not checked (92), identity not proven (2).

**Why it happens.** The program fetches something from an address in a request: a picture, a feed, the answer of a web hook. The server stands inside the network. So a client from outside reaches machines through it that he cannot reach himself.

**What one has to know.** The address right before the connection opens, and the number that its name leads to. Which part of the address the client wrote. Where the client is, and whether the program let him in.

**What stops it.** Nobody may get further through the server than he gets without it. A client from outside may not send it to this machine, to the address where a hoster keeps the keys of the machine, to a number in the private network, or over a protocol that is not meant for documents. A client in the same network may name a machine there, because he can go there himself.

**Why this holds for an unknown product.** The answer follows from the two ends of the connection. Programs open connections in a few methods of the platform and of Netty.

**What ordinary programs do.** A feed, a picture or a web hook at any address on the internet. Members of a cluster that tell each other where they are. An administrator who enters the address of a database.

**What is not stopped.**

- A connection to a public address is never stopped. If the program sends its own password along, the attacker gets it (VMware vRealize Operations, CVE-2021-21975).
- A machine of the private network that a request gives by its name, or alone by its number, is recorded and not stopped, unless the agent knows that nobody is logged in. Many products ask for the name of a server (Oracle E-Business Suite, CVE-2025-61884).
- The same holds for this machine when the request says only which server and port, and the program says what it asks there (SonicWall SMA1000, CVE-2026-15409).

**Shown for attacks**, rules `connect_inside`, `connect_private`, `read_elsewhere`, `read_private`: [`connect_inside::address-of-this-machine`](../rules/cases/connect_inside.toml), [`connect_inside::credentials-that-the-hoster-keeps`](../rules/cases/connect_inside.toml), [`read_elsewhere::address-that-is-a-file`](../rules/cases/read_elsewhere.toml), [`connect_private::address-in-the-private-network`](../rules/cases/connect_private.toml), [`geoserver/40822-java17.sh`](../acceptance/vulhub/geoserver/40822-java17.sh), [`JudgeTest.Connections.theRequestMayNotSendTheServerToItself`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java).

**Shown for ordinary programs**: [`connect_inside::benign-address-of-somebody-else`](../rules/cases/connect_inside.toml), [`connect_inside::benign-value-in-the-path`](../rules/cases/connect_inside.toml), [`connect_private::benign-client-in-the-same-network`](../rules/cases/connect_private.toml), [`JudgeTest.Connections.membersOfAClusterTellEachOtherWhereTheyAre`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java), [tests of zookeeper](../corpus/ordinary/zookeeper.jsonl.gz), [tests of flink](../corpus/ordinary/flink.jsonl.gz).

<a id="read"></a>

### A file is read

1,675 known, 33 exploited. Causes: data picks a file (1,495), permission not checked (126), identity not proven (27), check and use disagree (14), not disclosed (8), not sorted (5).

**Why it happens.** A request says which file to show, and the program puts the name behind a directory of its own. `../` leads out of that directory. Or the program takes a whole path and opens whatever it names.

**What one has to know.** The path as the program passes it on, before anything cleans it. Which part of it the client wrote. Which files the program has read for itself, and which directories a server hides from its clients.

**What stops it.** A client may name a file within the directory that the program chose. He may not leave that directory. And he may not name a place where no file for a client can be: the directories of the operating system, keys below somebody's home, `WEB-INF`, or by its whole path a file that the program has read for itself.

**Why this holds for an unknown product.** Files are opened in a few methods of the platform. Where a path leads, and what belongs to the operating system, does not depend on the product.

**What ordinary programs do.** The download of `report.pdf`. A path with `..` in it that stays inside. A program that reads `/etc/localtime` or its own configuration while it serves somebody.

**What is not stopped.**

- A whole path to an ordinary file is refused only to a client who the agent knows is not logged in. If the agent cannot read the login, it records the path. For people who are logged in the path passes. Many programs pass whole paths back and forth.
- A file of the product itself that lies below the right directory can be named like any other (CrushFTP, CVE-2024-4040).

**Shown for attacks**, rules `read_elsewhere`, `read_private`, `write_elsewhere`: [`read_private::parameter-is-a-file-of-the-machine`](../rules/cases/read_private.toml), [`read_private::configuration-that-an-application-hides`](../rules/cases/read_private.toml), [`read_elsewhere::name-that-climbs-out-of-the-files`](../rules/cases/read_elsewhere.toml), [`read_elsewhere::steps-that-are-encoded-twice`](../rules/cases/read_elsewhere.toml), [`flink/17519-java8.sh`](../acceptance/vulhub/flink/17519-java8.sh), [`metabase/41277-java11.sh`](../acceptance/vulhub/metabase/41277-java11.sh), [`jenkins/23897-java17.sh`](../acceptance/vulhub/jenkins/23897-java17.sh), [`JudgeTest.Files.theRequestMayNotLeaveTheDirectory`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java).

**Shown for ordinary programs**: [`read_elsewhere::benign-file`](../rules/cases/read_elsewhere.toml), [`read_elsewhere::benign-steps-that-stay-inside`](../rules/cases/read_elsewhere.toml), [`read_private::benign-file-of-the-machine-that-the-program-reads`](../rules/cases/read_private.toml), [`JudgeTest.Files.theRequestMayNameAFileInTheDirectory`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java), [tests of geoserver](../corpus/ordinary/geoserver.jsonl.gz), [tests of camel](../corpus/ordinary/camel.jsonl.gz).

<a id="write"></a>

### A file is written, uploaded or deleted

1,248 known, 34 exploited. Causes: data picks a file (1,097), permission not checked (100), identity not proven (21), race (16), not disclosed (9), data changes a setting (2), check and use disagree (2), not sorted (1).

**Why it happens.** An upload keeps the name that the client gave it, an archive is unpacked under the names that stand in it, or a path comes from a request. A file that lands where the server looks for pages becomes a program of the attacker. So does a file that lands where the operating system looks for scripts.

**What one has to know.** The path, and what is written. Which part of the path the client or the archive wrote. Whether the server runs what lies at that place, and whether the program's own code speaks of such files. Whether the program let the client in.

**What stops it.** A client may name a file in the directory that the program chose. He may not leave that directory. He may not give a file the ending with which this server runs it, such as `.jsp`, at a place where the server looks for such files. And he may not choose a place from which the operating system runs scripts or lets people in. What stands in an archive is the word of whoever packed it, so the same holds for it.

**Why this holds for an unknown product.** Files are written in a few methods of the platform. Which files a Java server runs is said by the standards for such servers. Some products run files with other endings as well. The agent knows those of ColdFusion, TeamCity, Quercus, Groovy and WebLogic, and no others.

**What ordinary programs do.** A picture or a report that is uploaded. A file called `page.jsp.txt`. An archive with directories in it. An editor who changes a page of his web site, and an administrator who installs an application: these two are recorded and not stopped.

**What is not stopped.**

- A page that only the browser runs is an ordinary upload: HTML, or a picture with a script in it (Atlassian Jira, CVE-2019-8394; Versa Director, CVE-2024-39717).
- A program for the operating system is an ordinary upload as well, even when the product later starts what lies there (Zoho ServiceDesk Plus, CVE-2021-44077).

**Shown for attacks**, rules `deploy`, `write_code`, `write_elsewhere`, `write_runnable`: [`write_runnable::upload-with-the-name-of-a-page`](../rules/cases/write_runnable.toml), [`write_runnable::upload-with-the-name-of-a-page-in-another-language`](../rules/cases/write_runnable.toml), [`write_elsewhere::archive-entry-that-climbs-out`](../rules/cases/write_elsewhere.toml), [`write_elsewhere::query-that-saves-its-result-as-a-class`](../rules/cases/write_elsewhere.toml), [`write_elsewhere::delete-outside-the-directory`](../rules/cases/write_elsewhere.toml), [`deploy::upload-with-the-name-of-an-application`](../rules/cases/deploy.toml), [`tomcat/12615-java8.sh`](../acceptance/vulhub/tomcat/12615-java8.sh), [`ofbiz/45195-java8.sh`](../acceptance/vulhub/ofbiz/45195-java8.sh), [`flink/java8.sh`](../acceptance/vulhub/flink/java8.sh), [`kkfileview/java8.sh`](../acceptance/vulhub/kkfileview/java8.sh), [`JudgeTest.Files.theRequestMayNotWriteAFileThatTheServerRuns`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java).

**Shown for ordinary programs**: [`write_runnable::benign-upload-that-only-looks-like-a-page`](../rules/cases/write_runnable.toml), [`write_elsewhere::benign-archive-entry`](../rules/cases/write_elsewhere.toml), [`write_elsewhere::benign-delete-of-ones-own-file`](../rules/cases/write_elsewhere.toml), [`write_elsewhere::benign-query-that-saves-its-result-as-a-table`](../rules/cases/write_elsewhere.toml), [`deploy::benign-archive-of-files`](../rules/cases/deploy.toml), [`write_runnable::page-editor-for-somebody-who-logged-in`](../rules/cases/write_runnable.toml) (only recorded), [`deploy::manager-for-somebody-who-logged-in`](../rules/cases/deploy.toml) (only recorded), [tests of nacos](../corpus/ordinary/nacos.jsonl.gz).

<a id="settings"></a>

### Data reaches a setting

63 known, 3 exploited. Causes: data changes a setting (63).

**Why it happens.** A framework copies the fields of a form into an object by their names: `user.city` calls `getUser().setCity(...)`. Nothing ends such a path. So a field called `class.module.classLoader...` leads from any object to the class loader and to the settings of the server. The drivers of databases read options out of the address of a database in a similar way.

**What one has to know.** The path of the property before it is set, or the address before the driver reads it, and who wrote which part.

**What stops it.** A form is about the program's own objects. A path that goes on behind `class`, `classLoader` or `protectionDomain` leaves them for the framework behind them, and no form means to go there. In the address of a database a client may write a name. He may not write an option that lets the driver rebuild objects, hand over local files or load a class.

**Why this holds for an unknown product.** Every Java object has a class. So this way out exists in every framework that sets properties by their names, and it is called the same in each.

**What ordinary programs do.** Fields that are called `className`, `order.class` or `connector.class`. The address of a database that an administrator types in.

**What is not stopped.**

- A path that stays within the program's own objects passes, whatever it means to the product, as `multipartRequestHandler...` in Struts 1 (CVE-2006-1547, CVE-2026-86218). No operation of the platform shows that it was wrong. The one that opens the installation of Confluence again is refused by its name (CVE-2023-22515).

**Shown for attacks**, rules `change_settings`: [`change_settings::form-field-that-leads-to-the-class-loader`](../rules/cases/change_settings.toml), [`change_settings::the-same-in-brackets-and-in-a-form`](../rules/cases/change_settings.toml), [`change_settings::database-name-that-goes-on-with-an-option`](../rules/cases/change_settings.toml), [`spring/java11.sh`](../acceptance/vulhub/spring/java11.sh), [`JudgeTest.Databases.theRequestMayNotNameAnOption`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java).

**Shown for ordinary programs**: [`change_settings::benign-field-names-about-classes`](../rules/cases/change_settings.toml), [`change_settings::benign-database-address`](../rules/cases/change_settings.toml), [tests of kafka](../corpus/ordinary/kafka.jsonl.gz), [tests of geoserver](../corpus/ordinary/geoserver.jsonl.gz).

<a id="misread"></a>

### The login and the program read one path in two ways

235 known, 18 exploited. Causes: check and use disagree (235).

**Why it happens.** A filter looks at the text of the path to see whether a login is needed. The server then decodes the path, drops what follows a semicolon, resolves `..`, and opens another page. `/public/..;/admin/` looks open to the one and is the page for administrators to the other.

**What one has to know.** The path as it arrived, before the server has changed it. And the path by which the program hands a request on to another of its pages.

**What stops it.** No ordinary client writes a path in this way: the standard for web addresses tells him to resolve `..` himself before he asks. So the agent refuses a path with a step that is encoded or that a semicolon follows, a path with a control character or with a plain letter that is encoded, a name that begins with two dots, and a parameter that has no name and makes the path look like an open file, as in `/admin;.js`. It need not know which filter would have been fooled. And a request may not name a hidden page, such as one in `WEB-INF`, for the program to go on to.

**Why this holds for an unknown product.** All this is said about the path alone. Only one line names a product: two slashes are one for most servers and mislead ColdFusion, so they are refused in front of its administration.

**What ordinary programs do.** A session in the path, as in `/shop;jsessionid=1A2B`. Encoded blanks, and letters of other languages. A second slash that a proxy has added. A program that asks itself for a page.

**What is not stopped.**

- The two may disagree about something else than the path: a header, the method, or where one request ends and the next begins. The agent does not see that.
- The end of a path that is open by mistake looks ordinary, as in `/pentaho/api/ldap/config/ldapTreeNodeChildren/require.js` (Pentaho, CVE-2022-43939).

**Shown for attacks**, rules `known_vulnerability`, `mislead_check`: [`mislead_check::steps-behind-a-semicolon`](../rules/cases/mislead_check.toml), [`mislead_check::page-that-ends-like-the-description-of-a-service`](../rules/cases/mislead_check.toml), [`mislead_check::two-dots-that-a-name-follows`](../rules/cases/mislead_check.toml), [`mislead_check::encoded-letter`](../rules/cases/mislead_check.toml), [`known_vulnerability::administration-behind-two-slashes`](../rules/cases/known_vulnerability.toml), [`mislead_check::encoded-step-before-a-hidden-directory`](../rules/cases/mislead_check.toml), [`mislead_check::parameter-names-the-page-to-go-on-to`](../rules/cases/mislead_check.toml), [`shiro/java8.sh`](../acceptance/vulhub/shiro/java8.sh), [`jetty/28164-java8.sh`](../acceptance/vulhub/jetty/28164-java8.sh), [`openfire/java17.sh`](../acceptance/vulhub/openfire/java17.sh), [`JudgeTest.Paths.theClientMayNotShowTheLoginAnotherPage`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java).

**Shown for ordinary programs**: [`mislead_check::benign-session-in-the-address`](../rules/cases/mislead_check.toml), [`mislead_check::benign-letters-of-other-languages`](../rules/cases/mislead_check.toml), [`mislead_check::benign-names-with-dots`](../rules/cases/mislead_check.toml), [`mislead_check::benign-file-that-is-encoded-twice`](../rules/cases/mislead_check.toml), [`mislead_check::benign-page-to-go-on-to`](../rules/cases/mislead_check.toml), [`JudgeTest.Paths.ordinaryPathsMayBeAsked`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java), [tests of nacos](../corpus/ordinary/nacos.jsonl.gz), [tests of geoserver](../corpus/ordinary/geoserver.jsonl.gz).

<a id="who"></a>

### Nobody checks who asks, or what he may do

6,042 known, 39 exploited. Causes: permission not checked (3,356), identity not proven (2,686).

**Why it happens.** A page asks for no login. Or it believes a header or a token that anybody can make, or a password that every copy is delivered with. Or it knows who asks and forgets to look whether he may.

**What one has to know.** Which page needs which right, and who this client really is.

**Why no principle stops it.** Only the product knows which of its pages are for whom, and here it is wrong about that itself. A page that forgot to ask for a login looks the same to the platform as a page that needs none. No text leaves its place and no file lies where it should not, so no operation shows the mistake.

**What is done instead.** What the attacker does behind the missing check is judged by the other cards, and more strictly when the agent knows that nobody is logged in. Many of these attacks end there. If the product takes the attacker for an administrator, the agent believes it: what is only recorded for administrators is only recorded for him. Some holes have a rule of their own, which knows the product. These are a token signed with a published secret (`request_default_jwt_secret`), a request that goes on after its token was refused (`request_jwt_verification_failure`), a client that calls itself a server of Nacos (`request_internal_identity`), and a job from somebody without the role that the operator has named (`request_remote_job_submission`). A login with a password that the product was delivered with is recorded (`request_default_credential`).

**What ordinary programs do.** The login page, the start page and every interface for other servers answer without a login, too.

**Shown for attacks**, rules `request_default_credential`, `request_default_jwt_secret`, `request_internal_identity`, `request_jwt_verification_failure`, `request_remote_job_submission`: [`hugegraph/43441-java11.sh`](../acceptance/vulhub/hugegraph/43441-java11.sh), [`dataease/49001-java21.sh`](../acceptance/vulhub/dataease/49001-java21.sh), [`nacos/29441-java8.sh`](../acceptance/vulhub/nacos/29441-java8.sh), [`hadoop/yarn-java8.sh`](../acceptance/vulhub/hadoop/yarn-java8.sh), [`request_default_credential::password-that-tomcat-was-delivered-with`](../rules/cases/request_default_credential.toml) (only recorded).

**Shown for ordinary programs**: [`request_default_jwt_secret::benign-token-with-another-signature`](../rules/cases/request_default_jwt_secret.toml), [`request_internal_identity::benign-server-that-asks-for-what-servers-ask`](../rules/cases/request_internal_identity.toml), [`request_default_credential::benign-password-of-ones-own`](../rules/cases/request_default_credential.toml).

<a id="script"></a>

### Text from a request runs as a script in somebody's browser

4,411 known, 6 exploited. Causes: text run by the browser (4,411).

**Why it happens.** The program puts text from a request into the page that answers it and does not write `<` as `&lt;`. The browser takes the text for a part of the page and runs the script in it. So an attacker sends somebody a link, or has a page of his own send a form, and his script runs with the login of whoever opens it.

**What one has to know.** What the program writes into the page, read as a browser reads it: where a tag begins, where the value of an attribute ends, what a script is. Which text came with a link or a form. And whether a page of the same site caused the request, which the browser says in a header.

**What stops it.** A client may fill in a value of a page, and only the program may write its grammar. The agent reads the page while the program writes it, and looks at every place where a browser runs something: a script, a handler such as `onclick`, an address that begins with `javascript:`, a tag that loads a script or another page. When text from a link or a form wrote what makes the place run, no more of the page goes out. When a page of the same site caused the request, somebody sees what he typed himself, and that is only recorded.

**Why this holds for an unknown product.** Every page goes from the program to the server, whatever library made it, and there the agent stands. How a browser reads a page is the same for all of them.

**What ordinary programs do.** A search for `a < b`, `O'Neill` or `<script>` that the page shows encoded, next to scripts of its own. A text with `<b>` and a link. An editor who looks at the page that he is writing, with a film in an `<iframe>`. An address such as `javascript:void(0)`.

**What is not stopped.**

- Most descriptions here do not say how the text gets into the page. Some of these are about a text that was [stored before](#stored-script), and that is not stopped.
- The agent sees pages that Tomcat, Jetty and Undertow send from the thread that serves the request. It does not see those of servers on Netty, such as WebFlux and Vert.x.
- Whoever can leave a link in the site itself gets around the rule. The request comes from a page of the same site then, and is only recorded.
- A client who names only the host from which a page loads its script is not stopped, because the page may well name the same host itself.
- Where the program puts a value into a script without quotes, the client may call a function of the page without arguments, as in `init()`. Many pages hold such a call themselves, and people search for it.

**Shown for attacks**, rules `page_grammar`: [`activemq/8006-java8.sh`](../acceptance/vulhub/activemq/8006-java8.sh), [`probes/entrances`](../probes/entrances/), [`page_grammar::script-in-a-text`](../rules/cases/page_grammar.toml), [`page_grammar::value-that-closes-its-attribute`](../rules/cases/page_grammar.toml), [`page_grammar::address-of-a-link-that-is-code`](../rules/cases/page_grammar.toml), [`page_grammar::value-that-ends-the-text-of-a-script`](../rules/cases/page_grammar.toml), [`page_grammar::value-that-says-where-the-browser-goes`](../rules/cases/page_grammar.toml), [`page_grammar::script-that-is-loaded-from-elsewhere`](../rules/cases/page_grammar.toml), [`page_grammar::form-that-another-site-sends-for-somebody-who-logged-in`](../rules/cases/page_grammar.toml).

**Shown for ordinary programs**: [`page_grammar::benign-search-for-a-script-in-a-page-with-scripts`](../rules/cases/page_grammar.toml), [`page_grammar::benign-comparison`](../rules/cases/page_grammar.toml), [`page_grammar::benign-name-that-breaks-a-script`](../rules/cases/page_grammar.toml), [`page_grammar::benign-text-with-markup`](../rules/cases/page_grammar.toml), [`page_grammar::benign-address-that-does-nothing`](../rules/cases/page_grammar.toml), [`page_grammar::benign-search-for-a-line-of-the-page`](../rules/cases/page_grammar.toml), [`page_grammar::editor-who-looks-at-a-page-before-others-do`](../rules/cases/page_grammar.toml) (only recorded).

<a id="stored-script"></a>

### A stored text, or the page itself, brings a script into somebody's browser

2,356 known, 6 exploited. Causes: text run by the browser (2,356).

**Why it happens.** Somebody writes a name, a comment or a mail with markup in it, and the program shows it later in a page for somebody else. Or the page that the server sends is harmless, and a script of the page takes a text from the address and writes it into the page.

**What one has to know.** Of a stored text, who wrote it and whether the program meant to let him write markup. Of the other kind, what a browser makes of the page after it has arrived.

**Why no principle stops it.** When a stored text is shown, the client who sent it is long gone, and the request that gets the page says nothing about it. The text does not tell either, because many programs take markup on purpose, such as mail, wikis and editors for web sites. What a page builds in the browser never passes the server. Often the text stands behind the `#` of the address, and a browser does not even send that part.

**What is done instead.** Nothing in the page. What somebody then does on the server with a stolen login is judged like everything that a logged-in person does.

**What ordinary programs do.** A mail with pictures, an article that is written in HTML, a page whose script shows a word from its address.

**No test for ordinary programs**: The agent refuses nothing here, so it cannot refuse anything ordinary.

<a id="forged"></a>

### Another site sends a request in somebody's name

62 known, 1 exploited. Causes: request forged through a browser (62).

**Why it happens.** A browser sends the cookies of a site along, whoever caused the request. So a page of an attacker can have the browser of a logged-in person send a form to a console, and the program runs the script in it as if that person had written it.

**What one has to know.** What the program does for the request, and whether a page of another site caused it. The browser says that in the header `Sec-Fetch-Site`.

**What stops it.** Some products let a logged-in person do what nobody else may, such as run a script or name a server inside the network. The agent only records that. But it holds for what the person wants. When the browser says that another site sent the form, the agent takes the client for a stranger, and what a stranger may not decide is refused.

**Why this holds for an unknown product.** The header comes from the browser and not from the program. What a stranger may not decide stands on the other cards, and none of them has to know the product.

**What ordinary programs do.** A payment service that sends somebody back with a form. A front end that is hosted at another address than the server that it asks.

**What is not stopped.**

- A link counts as the wish of whoever follows it, because sites link to each other, also with a query in the address. Some programs, among them plugins of Jenkins, run a script on such a request as well.
- Browsers send this header only to sites with HTTPS and to the machine itself. Without it the request counts as the wish of the person.

**Shown for attacks**, rules `connect_private`, `write_code`: [`write_code::script-console-that-a-page-of-another-site-asks`](../rules/cases/write_code.toml), [`connect_private::form-that-a-page-of-another-site-sends-in-his-name`](../rules/cases/connect_private.toml).

**Shown for ordinary programs**: [`query_grammar::benign-form-with-which-a-payment-service-sends-somebody-back`](../rules/cases/query_grammar.toml), [`connect_private::front-end-at-another-address`](../rules/cases/connect_private.toml) (only recorded).

<a id="led-elsewhere"></a>

### Another site uses somebody's browser

1,433 known, 2 exploited. Causes: request forged through a browser (1,433).

**Why it happens.** A page of an attacker has the browser of a logged-in person change a password without his knowing it, or has a plugin of Jenkins log in at the attacker's own server with a password that Jenkins keeps. Or it shows the program in a frame and lets him click on what he does not see. Or the program sends a browser on to an address that stands in a link.

**What one has to know.** Whether the person wanted this request, and which requests of this program change something.

**Why no principle stops it.** The request is real. It comes from the right browser with the right login, and what it changes are data of the program, about which only the program knows. A connection to a public address is what every web hook makes. And links from one site to another are what the web is made of, also those that go on to a third, as every login at another site does.

**What is done instead.** Nothing. A form of another site that has the server itself do something, such as run a script, is held by the card [before this one](#forged).

**What ordinary programs do.** Every link and every form that leads from one site to another.

**No test for ordinary programs**: The agent refuses nothing here, so it cannot refuse anything ordinary.

<a id="secret"></a>

### A secret lies open

3,109 known, 7 exploited. Causes: secret in the open (3,109).

**Why it happens.** The program writes a password into a log, shows an error with details of its inside, keeps a key in a file that everybody can read, or answers with more than was asked for.

**What one has to know.** Which text is a secret, and who may see it.

**Why no principle stops it.** A secret looks like any other text, and the program itself writes it down or sends it. To show data to clients is what programs are for, and only the product knows which data is for whom.

**What is done instead.** Nothing by itself. If the secret lies in a file that a request names, the card about reading files holds. When the program writes down its whole memory for somebody whom it did not let in, the rule `read_memory` refuses that, whatever the request says. The optional rule `response_dataLeak` finds numbers of identity cards, mobile phones and payment cards in answers.

**What ordinary programs do.** Every answer with data in it.

**No test for ordinary programs**: The agent refuses nothing here unless a policy asks for it.

<a id="cryptography"></a>

### A secret can be guessed or computed

447 known, 0 exploited. Causes: weak cryptography (447).

**Why it happens.** A token is made from numbers that can be foretold, a password is kept with an old method that can be undone, or a comparison takes longer the more characters are right.

**What one has to know.** What a number, a hash or a key is used for.

**Why no principle stops it.** The agent could see that a program uses MD5 or a simple random number. Both are ordinary for check sums, for caches and for tests, and nothing shows what the result is for. And whoever has guessed a token sends a right one.

**What is done instead.** Two things follow from keys that are known. A token that is signed with a secret from the published source of a product is recognised (`request_default_jwt_secret`). And what a client has encrypted, and the program decrypts, counts as the client's own words, so everything that these words decide is judged.

**What ordinary programs do.** A check sum for a download, a key for a cache, a list in random order.

**Shown for attacks**, rules `create_type`, `request_default_jwt_secret`: [`shiro/4437-java8.sh`](../acceptance/vulhub/shiro/4437-java8.sh), [`request_default_jwt_secret::token-signed-with-the-secret-of-hugegraph`](../rules/cases/request_default_jwt_secret.toml), [`RequestTest.whatAClientEncryptedIsTheClientsToo`](../agents/java21/src/test/java/io/ohmyrasp/agent/hook/RequestTest.java).

**Shown for ordinary programs**: [`request_default_jwt_secret::benign-token-with-another-signature`](../rules/cases/request_default_jwt_secret.toml), [`request_default_jwt_secret::benign-token-of-a-product-with-its-own-secret`](../rules/cases/request_default_jwt_secret.toml).

<a id="work"></a>

### Work without end

2,184 known, 1 exploited. Causes: too much work (1,882), not disclosed (204), permission not checked (42), identity not proven (38), race (13), check and use disagree (5).

**Why it happens.** A small message makes the program do very much: a document that unpacks to gigabytes, a pattern that is tried in every way, a length that is believed without a look, thousands of requests that are begun and given up. Or an error that nobody caught ends a thread.

**What one has to know.** How much work is too much for this request on this machine.

**Why no principle stops it.** Every step is ordinary, and only their number does harm. A large upload and an attack differ in nothing but a number, and the operator knows the right one, not the agent.

**What is done instead.** Nothing. Limits belong into the server, into the proxy in front of it and into the settings of the libraries.

**What ordinary programs do.** A large upload, a report over ten years, a busy day.

**No test for ordinary programs**: The agent refuses nothing here, so it cannot refuse anything ordinary.

<a id="native"></a>

### A memory error below Java

230 known, 0 exploited. Causes: memory error below Java (230).

**Why it happens.** Native code of the JVM or of a library reads or writes outside its memory, because it believes a length or counts wrongly.

**What one has to know.** The numbers that the native code is given, and what it does with them.

**Why no principle stops it.** Java cannot see the memory of native code. Each of these flaws is one mistake in one version of one library, and what stops one does not stop the next.

**What is done instead.** Two such mistakes are repaired by name, because their input comes over the network: Base64 text that makes the decoder of the JVM write too far (`base64_avx512_tail_underflow`, CVE-2026-114938), and compressed blocks between the nodes of Elasticsearch (CVE-2026-82303).

**What ordinary programs do.** Any long text in Base64, and any compressed block.

**Shown for attacks**, rules `base64_avx512_tail_underflow`: [`base64_avx512_tail_underflow::text-that-ends-so`](../rules/cases/base64_avx512_tail_underflow.toml), [`probes/elastic-lz4`](../probes/elastic-lz4/).

**Shown for ordinary programs**: [`base64_avx512_tail_underflow::benign-long-text`](../rules/cases/base64_avx512_tail_underflow.toml), [`probes/elastic-lz4`](../probes/elastic-lz4/).

<a id="format"></a>

### Text breaks out of a log, a header, a mail or a table

211 known, 0 exploited. Causes: text in another format (211).

**Why it happens.** The program writes text from a client into something that is read line by line or field by field. A line break in the text begins an entry of its own: a second header, a false line in a log, a formula in a table.

**What one has to know.** What is being written, be it a log, a mail, a table or a header, and where one entry ends.

**Why no principle stops it.** The reasoning of the card about queries would fit: the text leaves its place. But no method of the platform says that a text is going to be a log or a table. It becomes one when somebody else reads it. And line breaks are ordinary in most of what people write.

**What is done instead.** Nothing.

**What ordinary programs do.** An address of several lines, a comment with paragraphs.

**No test for ordinary programs**: The agent refuses nothing here, so it cannot refuse anything ordinary.

<a id="race"></a>

### Something changes between the check and the use

143 known, 0 exploited. Causes: race (143).

**Why it happens.** The program looks at something and uses it a moment later, and in between somebody else changes it. Or it puts a temporary file where others can read or replace it.

**What one has to know.** Which two steps belong together, and what may not happen between them.

**Why no principle stops it.** The agent sees every operation, and not the promise that connects two of them. In every server the operations of many threads are mixed.

**What is done instead.** The operation at the end is judged as always. A page that is uploaded or a program that is started gets no better by being quick.

**What ordinary programs do.** Every server that serves two clients at the same time.

**No test for ordinary programs**: The agent refuses nothing here, so it cannot refuse anything ordinary.

<a id="hostile"></a>

### The program itself is hostile

16 known, 0 exploited. Causes: hostile code (16).

**Why it happens.** Somebody changed a library before it was published, or published one with a name that is easy to mistake. The operator installs it like any other.

**What one has to know.** What the library was meant to do.

**Why no principle stops it.** The agent takes the word of the program: what stands in its code is its own will. Code that was changed before the start looks the same as code that was not. It also runs in the same process as the agent and could switch it off.

**What is done instead.** The rule `known_attack` refuses a few things whoever wants them, such as a shell that is handed to another machine. That is no protection against a library that wants to do harm. Check what you install.

**What ordinary programs do.** Every library that starts a program or opens a connection.

**Shown for attacks**, rules `known_attack`: [`known_attack::shell-for-another-machine`](../rules/cases/known_attack.toml).

**Shown for ordinary programs**: [`known_attack::benign-check-whether-a-port-answers`](../rules/cases/known_attack.toml).

<a id="undisclosed"></a>

### The source does not say what is wrong

6,074 known, 0 exploited. Causes: not disclosed (5,799), not sorted (275).

**Why it happens.** The advisory says what an attacker gains and keeps the mistake to itself, as the quarterly lists of Oracle do. Or the script that sorts the descriptions did not understand this one.

**What one has to know.** What the mistake is.

**Why no principle stops it.** Nobody can say which principle holds for a mistake that is not described.

**What is done instead.** The agent judges operations and does not need to know the mistake. When such an attack starts a program, reads a file or asks a database, the card about that operation holds. Whether it does so cannot be shown from the description.

**What ordinary programs do.** Unknown, as the attack is.

**No test for ordinary programs**: There is nothing to compare.

<a id="outside"></a>

### Not in a server

423 known, 12 exploited. Causes: not disclosed (224), data picks a file (32), permission not checked (30), secret in the open (26), memory error below Java (25), identity not proven (13), text run as code (12), too much work (11), not sorted (9), object rebuilt from data (7), text run by the browser (7), text in a system command (6), weak cryptography (5), XML that loads something (5), data picks an address (3), request forged through a browser (2), race (2), text in a database query (2), text in another format (1), hostile code (1).

**Why it happens.** The flaw is in the part of Java that ran programs from web pages in the browser, or in a program on somebody's desk: an editor, a tool, a game.

**What one has to know.** The agent would have to run there.

**Why no principle stops it.** The agent protects servers. In a browser and on a desk it is not there, and what runs there is a program that the person has started himself.

**What is done instead.** Nothing.

**What ordinary programs do.** Every program that a person starts.

**No test for ordinary programs**: The agent is not there.

## Exploited vulnerabilities

These are about Java and stand in the [catalogue of CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), which lists what has been used in real attacks. A daily run fails when the catalogue has one that is missing here.

| Answer | Vulnerabilities | What it means |
|---|---:|---|
| [Shown with the product itself](#answer-scenario) | 45 | A script attacks the vulnerable product without the agent, which succeeds, and with it, which fails. |
| [The same operation is stopped in a test](#answer-card) | 179 | The product itself was not attacked here. The test makes the operation that the description names, with a request of the same form. |
| [Stopped in one way and not in another](#answer-partly) | 11 | The reason says which way is left. |
| [Only recorded](#answer-recorded) | 6 | The agent sees the operation and writes an event. It does not stop it, because ordinary use looks the same. |
| [Not stopped](#answer-none) | 64 | The harm is done without an operation that somebody from outside decided, as far as the agent can tell. |
| [Not known](#answer-unknown) | 20 | What is public does not say enough about the operation. |

<a id="answer-scenario"></a>

### Shown with the product itself

| Vulnerability | Product | Card | Shown by | Remark |
|---|---|---|---|---|
| CVE-2026-34486 | Apache Tomcat | [Objects are built from data](#objects) | [`tomcat/34486-java8.sh`](../acceptance/vulhub/tomcat/34486-java8.sh) |  |
| CVE-2026-34197 | Apache ActiveMQ | [Text runs as code in the JVM](#code) | [`activemq/java17.sh`](../acceptance/vulhub/activemq/java17.sh) |  |
| CVE-2025-24813 | Apache Tomcat | [Objects are built from data](#objects) | [`tomcat/24813-java8.sh`](../acceptance/vulhub/tomcat/24813-java8.sh) |  |
| CVE-2024-45195 | Apache OFBiz | [A file is written, uploaded or deleted](#write) | [`ofbiz/45195-java8.sh`](../acceptance/vulhub/ofbiz/45195-java8.sh) |  |
| CVE-2024-38856 | Apache OFBiz | [Text runs as code in the JVM](#code) | [`ofbiz/38856-java8.sh`](../acceptance/vulhub/ofbiz/38856-java8.sh) |  |
| CVE-2024-36401 | OSGeo GeoServer | [Text runs as code in the JVM](#code) | [`geoserver/java17.sh`](../acceptance/vulhub/geoserver/java17.sh), [`write_code::condition-in-a-path-that-calls-a-method`](../rules/cases/write_code.toml) | The name of a property is a path in which a condition calls methods. |
| CVE-2024-27348 | Apache HugeGraph-Server | [Text runs as code in the JVM](#code) | [`hugegraph/java11.sh`](../acceptance/vulhub/hugegraph/java11.sh) |  |
| CVE-2024-27198 | JetBrains TeamCity | [The login and the program read one path in two ways](#misread) | [`teamcity/27198-java17.sh`](../acceptance/vulhub/teamcity/27198-java17.sh) |  |
| CVE-2024-23897 | Jenkins Command Line Interface (CLI) | [A file is read](#read) | [`jenkins/23897-java17.sh`](../acceptance/vulhub/jenkins/23897-java17.sh) |  |
| CVE-2023-46604 | Apache ActiveMQ | [Objects are built from data](#objects) | [`activemq/46604-java11.sh`](../acceptance/vulhub/activemq/46604-java11.sh) |  |
| CVE-2023-42793 | JetBrains TeamCity | [A program is started](#program) | [`teamcity/42793-java17.sh`](../acceptance/vulhub/teamcity/42793-java17.sh) | A path that ends in /RPC2 gets past the login, and the product then hands out the key of an administrator. The agent refuses that request by its name. The program that a parameter would name afterwards is refused as well. |
| CVE-2023-33246 | Apache RocketMQ | [A program is started](#program) | [`rocketmq/java8.sh`](../acceptance/vulhub/rocketmq/java8.sh) |  |
| CVE-2023-32315 | Ignite Realtime Openfire | [The login and the program read one path in two ways](#misread) | [`openfire/java17.sh`](../acceptance/vulhub/openfire/java17.sh) |  |
| CVE-2023-29300 | Adobe ColdFusion | [Objects are built from data](#objects) | [`coldfusion/29300-java11.sh`](../acceptance/vulhub/coldfusion/29300-java11.sh) |  |
| CVE-2023-26360 | Adobe ColdFusion | [A file is read](#read) | [`coldfusion/26360-java11.sh`](../acceptance/vulhub/coldfusion/26360-java11.sh) |  |
| CVE-2023-22515 | Atlassian Confluence Data Center and Server | [Data reaches a setting](#settings) | [`confluence/setup-boundaries.sh`](../acceptance/vulhub/confluence/setup-boundaries.sh) | The name of a parameter leads through objects of the product to the setting that the installation is not finished. Any form may have such a path, so the agent knows this one by its name. |
| CVE-2023-21839 | Oracle WebLogic Server | [A look-up fetches code](#lookup) | [`weblogic/21839-java8.sh`](../acceptance/vulhub/weblogic/21839-java8.sh) |  |
| CVE-2022-24816 | OSGeo JAI-EXT | [Text runs as code in the JVM](#code) | [`geoserver/24816-java17.sh`](../acceptance/vulhub/geoserver/24816-java17.sh) |  |
| CVE-2022-22965 | VMware Spring Framework | [Data reaches a setting](#settings) | [`spring/java11.sh`](../acceptance/vulhub/spring/java11.sh) |  |
| CVE-2022-22963 | VMware Tanzu Spring Cloud | [Text runs as code in the JVM](#code) | [`spring/function-java8.sh`](../acceptance/vulhub/spring/function-java8.sh) |  |
| CVE-2022-22947 | VMware Spring Cloud Gateway | [Text runs as code in the JVM](#code) | [`spring/gateway-java8.sh`](../acceptance/vulhub/spring/gateway-java8.sh) |  |
| CVE-2021-44228 | Apache Log4j2 | [A look-up fetches code](#lookup) | [`log4j/solr-java8.sh`](../acceptance/vulhub/log4j/solr-java8.sh) |  |
| CVE-2021-41277 | Metabase | [A file is read](#read) | [`metabase/41277-java11.sh`](../acceptance/vulhub/metabase/41277-java11.sh) |  |
| CVE-2020-17530 | Apache Struts | [Text runs as code in the JVM](#code) | [`struts2/s2061-java8.sh`](../acceptance/vulhub/struts2/s2061-java8.sh) |  |
| CVE-2020-17519 | Apache Flink | [A file is read](#read) | [`flink/17519-java8.sh`](../acceptance/vulhub/flink/17519-java8.sh) |  |
| CVE-2020-14883 | Oracle WebLogic Server | [Text runs as code in the JVM](#code) | [`weblogic/14883-java8.sh`](../acceptance/vulhub/weblogic/14883-java8.sh) |  |
| CVE-2020-14882 | Oracle WebLogic Server | [The login and the program read one path in two ways](#misread) | [`weblogic/14883-java8.sh`](../acceptance/vulhub/weblogic/14883-java8.sh) | The script needs this way round the login and then CVE-2020-14883. |
| CVE-2020-10199 | Sonatype Nexus Repository | [Text runs as code in the JVM](#code) | [`nexus/10199-java8.sh`](../acceptance/vulhub/nexus/10199-java8.sh) |  |
| CVE-2020-7961 | Liferay Portal | [Objects are built from data](#objects) | [`liferay-portal/7961-java8.sh`](../acceptance/vulhub/liferay-portal/7961-java8.sh) |  |
| CVE-2020-1938 | Apache Tomcat | [A file is read](#read) | [`tomcat/1938-java8.sh`](../acceptance/vulhub/tomcat/1938-java8.sh) |  |
| CVE-2019-17558 | Apache Solr | [Text runs as code in the JVM](#code) | [`solr/velocity-java8.sh`](../acceptance/vulhub/solr/velocity-java8.sh) |  |
| CVE-2019-0193 | Apache Solr | [Text runs as code in the JVM](#code) | [`solr/dataimport-java8.sh`](../acceptance/vulhub/solr/dataimport-java8.sh) |  |
| CVE-2018-1000861 | Jenkins Stapler Web Framework | [Text runs as code in the JVM](#code) | [`jenkins/1000861-java8.sh`](../acceptance/vulhub/jenkins/1000861-java8.sh) |  |
| CVE-2018-11776 | Apache Struts | [Text runs as code in the JVM](#code) | [`struts2/s2057-java8.sh`](../acceptance/vulhub/struts2/s2057-java8.sh) |  |
| CVE-2018-1273 | VMware Tanzu Spring Data Commons | [Text runs as code in the JVM](#code) | [`spring/data-commons-java8.sh`](../acceptance/vulhub/spring/data-commons-java8.sh) |  |
| CVE-2017-1000353 | Jenkins | [Objects are built from data](#objects) | [`jenkins/1000353-java8.sh`](../acceptance/vulhub/jenkins/1000353-java8.sh) |  |
| CVE-2017-12615 | Apache Tomcat | [A file is written, uploaded or deleted](#write) | [`tomcat/12615-java8.sh`](../acceptance/vulhub/tomcat/12615-java8.sh) |  |
| CVE-2017-9805 | Apache Struts | [Objects are built from data](#objects) | [`struts2/s2052-java8.sh`](../acceptance/vulhub/struts2/s2052-java8.sh) |  |
| CVE-2017-9791 | Apache Struts 1 | [Text runs as code in the JVM](#code) | [`struts2/s2048-java8.sh`](../acceptance/vulhub/struts2/s2048-java8.sh) |  |
| CVE-2017-5638 | Apache Struts | [Text runs as code in the JVM](#code) | [`struts2/s2045-java8.sh`](../acceptance/vulhub/struts2/s2045-java8.sh) |  |
| CVE-2017-3066 | Adobe ColdFusion | [Objects are built from data](#objects) | [`coldfusion/3066-java8.sh`](../acceptance/vulhub/coldfusion/3066-java8.sh) |  |
| CVE-2016-4437 | Apache Shiro | [Objects are built from data](#objects) | [`shiro/4437-java8.sh`](../acceptance/vulhub/shiro/4437-java8.sh) |  |
| CVE-2016-3081 | Apache Struts | [Text runs as code in the JVM](#code) | [`struts2/s2032-java8.sh`](../acceptance/vulhub/struts2/s2032-java8.sh) |  |
| CVE-2015-1427 | Elasticsearch | [Text runs as code in the JVM](#code) | [`elasticsearch/1427-java8.sh`](../acceptance/vulhub/elasticsearch/1427-java8.sh) |  |
| CVE-2014-3120 | Elasticsearch | [Text runs as code in the JVM](#code) | [`elasticsearch/3120-java8.sh`](../acceptance/vulhub/elasticsearch/3120-java8.sh) |  |

<a id="answer-card"></a>

### The same operation is stopped in a test

| Vulnerability | Product | Card | Shown by | Remark |
|---|---|---|---|---|
| CVE-2026-156442 | Quantum CatDV | [A query asks for something else](#query) | [`query_grammar::the-same-from-somebody-who-logged-in`](../rules/cases/query_grammar.toml) | A value from somebody who logged in closes its quote. |
| CVE-2026-146868 | Mitel MiCollab and MiVoice | [A file is written, uploaded or deleted](#write) | [`write_runnable::somebody-who-logged-in-names-a-page-where-no-code-expects-one`](../rules/cases/write_runnable.toml) | Somebody who logged in uploads a page. |
| CVE-2026-129448 | Apache Roller | [Objects are built from data](#objects) | [`create_type::object-stream-with-compiled-templates`](../rules/cases/create_type.toml) | The stream stands in an XML-RPC message, in Base64. |
| CVE-2026-129243 | OSGeo GeoServer | [The login and the program read one path in two ways](#misread) | [`known_vulnerability::service-with-something-in-front-of-its-name`](../rules/cases/known_vulnerability.toml) | The name of a service has something put before it. The check does not know that name, and the code behind it does. The agent knows that request by its name. |
| CVE-2026-105134 | AhsayCBS | [A program is started](#program) | [`command_grammar::form-field-goes-on-with-a-command`](../rules/cases/command_grammar.toml) | A field of a request goes on with a command. |
| CVE-2026-90436 | Apache Axis | [Objects are built from data](#objects) | [`activemq/46604-java11.sh`](../acceptance/vulhub/activemq/46604-java11.sh) | The message names a class and one text for it. As in the script, the class reads a Spring configuration from the address in the text, and that is refused. |
| CVE-2026-86218 | N-able N-central | [A program is started](#program) | [`known_vulnerability::field-that-reaches-into-the-reader-of-uploads`](../rules/cases/known_vulnerability.toml) | The names of form fields lead through the object that reads uploads to the settings of the server. No program asks for such a field, so the agent refuses it by its name. The program that a changed setting would start is refused as well. |
| CVE-2026-83548 | SonicWall SMA1000 Appliances | [The server connects where a client sends it](#address) | [`connect_inside::address-of-this-machine`](../rules/cases/connect_inside.toml) | The first line of the request holds the whole address of a service on the same machine, and the server passes it on. |
| CVE-2026-82078 | PaperCut NG/MF | [Text runs as code in the JVM](#code) | [`load_code::database-address-with-a-script`](../rules/cases/load_code.toml), [`write_elsewhere::query-that-saves-its-result-as-a-class`](../rules/cases/write_elsewhere.toml), [`probes/observed`](../probes/observed/) | The settings come with CVE-2026-81578. The address of a database that runs a script is refused. In older versions a statement for Derby writes the class first, and that file is refused. |
| CVE-2026-81578 | PaperCut NG/MF | [Nobody checks who asks, or what he may do](#who) | [`KnownVulnerabilitiesTest.aProductIsAskedOnlyWhereItRuns`](../agents/java21/src/test/java/io/ohmyrasp/agent/hook/KnownVulnerabilitiesTest.java) | A request to a page that is open to everybody calls a part of a page for administrators. The agent knows that request by its name. |
| CVE-2026-76504 | Cisco Catalyst SD-WAN Manager | [The login and the program read one path in two ways](#misread) | [`mislead_check::encoded-letter`](../rules/cases/mislead_check.toml) | The path of the login holds a letter in its encoded form, which the check does not know. |
| CVE-2026-72898 | Metabase | [A query asks for something else](#query) | [`query_grammar::name-that-closes-its-quote`](../rules/cases/query_grammar.toml) | A value in a JSON body goes on as a query. |
| CVE-2026-63077 | JetBrains TeamCity | [Objects are built from data](#objects) | [`create_type::xml-with-a-process`](../rules/cases/create_type.toml), [`write_runnable::upload-with-the-name-of-a-page-in-another-language`](../rules/cases/write_runnable.toml) | XStream reads the message, and a type that calls methods is refused. The public attack goes on through a database that writes a page ending in .jspws, and the agent knows this ending. |
| CVE-2026-49869 | Kestra OSS | [A program is started](#program) | [`run_script::stored-script-is-started`](../rules/cases/run_script.toml) | A path that only looks as if it were open to everybody gets past the login, and that passes. The workflow that is then stored starts a script, and that is refused. |
| CVE-2026-48282 | Adobe ColdFusion | [A file is read](#read) | [`JudgeTest.Files.theRequestMayNotLeaveTheDirectory`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The vendor does not say whether the file is read or written. A name that climbs out is refused for both. |
| CVE-2026-21589 | Atlassian Multiple Products | [A file is read](#read) | [`JudgeTest.Paths.theClientMayNotChooseAHiddenPageForTheProgram`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java), [`JudgeTest.Files.theRequestMayNotLeaveTheDirectory`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The path of a web resource leads to a hidden file of the application. Both ways to get there are judged: the server goes on to it, or opens it. |
| CVE-2026-20320 | Cisco BroadWorks | [An XML document loads something](#document) | [`read_private::entity-of-a-document-from-elsewhere`](../rules/cases/read_private.toml) | The document comes over a protocol of its own. The agent sees what was read from a socket, whatever the protocol. |
| CVE-2026-20262 | Cisco Catalyst SD-WAN Manager | [A file is written, uploaded or deleted](#write) | [`write_elsewhere::somebody-who-logged-in-climbs-out-too`](../rules/cases/write_elsewhere.toml) | Somebody who logged in names the upload, and it climbs out of its directory. |
| CVE-2026-20230 | Cisco Unified Communications Manager | [The server connects where a client sends it](#address) | [`connect_inside::address-of-this-machine`](../rules/cases/connect_inside.toml) | The client names the address that the server fetches. |
| CVE-2026-20131 | Cisco Secure Firewall Management Center (FMC) | [Objects are built from data](#objects) | [`create_type::object-stream-with-compiled-templates`](../rules/cases/create_type.toml) | The stream is a part of a request without a login. |
| CVE-2026-20122 | Cisco Catalyst SD-WAN Manager | [A file is written, uploaded or deleted](#write) | [`write_elsewhere::somebody-who-logged-in-climbs-out-too`](../rules/cases/write_elsewhere.toml) | Somebody whose login only allows to read uploads a file that replaces any other, so its name leads out of the directory for uploads. |
| CVE-2026-12569 | PTC Windchill and FlexPLM | [Objects are built from data](#objects) | [`create_type::object-stream-outside-a-request`](../rules/cases/create_type.toml) | The vendor does not say how the stream gets in. It is judged where it is rebuilt. |
| CVE-2025-68645 | Synacor Zimbra Collaboration Suite (ZCS) | [A file is read](#read) | [`JudgeTest.Paths.theClientMayNotChooseAHiddenPageForTheProgram`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | A parameter names the page that the server includes, and it is a hidden file. |
| CVE-2025-61882 | Oracle E-Business Suite | [Text runs as code in the JVM](#code) | [`JudgeTest.Named.aStyleSheetThatStartsAProgramIsStopped`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The server fetches a style sheet from the attacker that calls a method of Java. The request that leads there passes, see CVE-2025-61884. |
| CVE-2025-61757 | Oracle Fusion Middleware | [Text runs as code in the JVM](#code) | [`mislead_check::page-that-ends-like-the-description-of-a-service`](../rules/cases/mislead_check.toml), [`JudgeTest.Named.codeMadeWhileTheProgramRanIsStopped`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The path ends in ;.wadl to get past the login, and that is refused. A program that the script in the body starts is refused as well. |
| CVE-2025-58360 | OSGeo GeoServer | [An XML document loads something](#document) | [`read_private::entity-of-a-document-in-the-body`](../rules/cases/read_private.toml) | The document is the style that a request for a map brings along. |
| CVE-2025-54253 | Adobe Experience Manager (AEM) Forms | [Text runs as code in the JVM](#code) | [`write_code::calls-that-open-the-sandbox-of-the-framework`](../rules/cases/write_code.toml) | A page for developers runs the expression in a parameter. |
| CVE-2025-54249 | Adobe Experience Manager | [The server connects where a client sends it](#address) | [`connect_inside::address-of-this-machine`](../rules/cases/connect_inside.toml) | The client names the address that the server fetches. |
| CVE-2025-48928 | TeleMessage TM SGNL | [Nobody checks who asks, or what he may do](#who) | [`read_memory::stranger-asks-for-the-memory`](../rules/cases/read_memory.toml) | It is the memory of CVE-2025-48927, in which passwords stand. |
| CVE-2025-48927 | TeleMessage TM SGNL | [Nobody checks who asks, or what he may do](#who) | [`read_memory::stranger-asks-for-the-memory`](../rules/cases/read_memory.toml) | An address that shows the whole memory is open to everybody. The product writes a file with all of it, and that is refused when it does so for somebody whom it did not let in. |
| CVE-2025-42999 | SAP NetWeaver | [Objects are built from data](#objects) | [`create_type::object-stream-with-compiled-templates`](../rules/cases/create_type.toml) | The stream is an upload. |
| CVE-2025-42884 | SAP NetWeaver | [A look-up fetches code](#lookup) | [`load_code::parameter-names-a-directory`](../rules/cases/load_code.toml) | A parameter names the directory in which the server looks something up. |
| CVE-2025-40551 | SolarWinds Web Help Desk | [Objects are built from data](#objects) | [`load_code::parameter-names-a-directory`](../rules/cases/load_code.toml) | It is the way of CVE-2024-28986 past its fix. |
| CVE-2025-40536 | SolarWinds Web Help Desk | [Nobody checks who asks, or what he may do](#who) | [`known_vulnerability::word-that-opens-closed-functions`](../rules/cases/known_vulnerability.toml) | A page that is open to everybody leads to functions that are not, when the query holds a certain word. The agent knows that request by its name. What follows is CVE-2025-40551. |
| CVE-2025-37164 | Hewlett Packard Enterprise (HPE) OneView | [A program is started](#program) | [`run_script::parameter-is-the-script`](../rules/cases/run_script.toml) | A field of the JSON body holds the whole command. |
| CVE-2025-34028 | Commvault Command Center | [A file is written, uploaded or deleted](#write) | [`write_elsewhere::name-that-climbs-out-of-the-uploads`](../rules/cases/write_elsewhere.toml) | A parameter says where the archive is unpacked, and it climbs out. The archive itself comes from a server of the attacker, and that passes. |
| CVE-2025-31324 | SAP NetWeaver | [A file is written, uploaded or deleted](#write) | [`write_runnable::upload-with-the-name-of-a-page`](../rules/cases/write_runnable.toml) | The upload has the name of a page. |
| CVE-2025-26399 | SolarWinds Web Help Desk | [Objects are built from data](#objects) | [`load_code::parameter-names-a-directory`](../rules/cases/load_code.toml) | It is the way of CVE-2024-28986 past its fix. |
| CVE-2025-24893 | XWiki Platform | [Text runs as code in the JVM](#code) | [`write_code::value-that-goes-on-in-a-script`](../rules/cases/write_code.toml) | What somebody searches for closes the text around it and goes on as a script. |
| CVE-2025-23006 | SonicWall SMA1000 Appliances | [Objects are built from data](#objects) | [`create_type::object-stream-with-compiled-templates`](../rules/cases/create_type.toml) | The stream is a part of a request without a login. |
| CVE-2025-10035 | Fortra GoAnywhere MFT | [Objects are built from data](#objects) | [`create_type::object-stream-with-compiled-templates`](../rules/cases/create_type.toml) | The stream is a part of the answer about a licence. That its signature was forged is not seen. |
| CVE-2025-8876 | N-able N-central | [A program is started](#program) | [`command_grammar::the-same-from-somebody-who-logged-in`](../rules/cases/command_grammar.toml) | A value from somebody who logged in goes on with a command. |
| CVE-2025-8875 | N-able N-central | [Objects are built from data](#objects) | [`create_type::object-stream-outside-a-request`](../rules/cases/create_type.toml) | The vendor does not say how the stream gets in. It is judged where it is rebuilt. |
| CVE-2025-4632 | Samsung MagicINFO 9 Server | [A file is written, uploaded or deleted](#write) | [`write_elsewhere::name-that-climbs-out-of-the-uploads`](../rules/cases/write_elsewhere.toml) | It is the way of CVE-2024-7399 with a bypass of its first fix. |
| CVE-2025-4576 | Liferay Portal and DXP | [Text from a request runs as a script in somebody's browser](#script) | [`page_grammar::script-in-a-text`](../rules/cases/page_grammar.toml) | A parameter is shown without being encoded. |
| CVE-2025-4428 | Ivanti Endpoint Manager Mobile (EPMM) | [Text runs as code in the JVM](#code) | [`write_code::text-that-becomes-part-of-a-template`](../rules/cases/write_code.toml) | A parameter becomes part of a message in which expressions are run. |
| CVE-2025-4388 | Liferay Portal and DXP | [Text from a request runs as a script in somebody's browser](#script) | [`page_grammar::script-in-a-text`](../rules/cases/page_grammar.toml) | A parameter is shown without being encoded. |
| CVE-2025-2776 | SysAid On-Prem | [An XML document loads something](#document) | [`read_private::entity-of-a-document-in-the-body`](../rules/cases/read_private.toml) | The document is the body of a request that names the address of the server. |
| CVE-2025-2775 | SysAid On-Prem | [An XML document loads something](#document) | [`read_private::entity-of-a-document-in-the-body`](../rules/cases/read_private.toml) | The document is the body of the request with which a machine reports to the server. |
| CVE-2024-57728 | SimpleHelp | [A file is written, uploaded or deleted](#write) | [`write_elsewhere::archive-entry-that-climbs-out`](../rules/cases/write_elsewhere.toml) | An administrator uploads an archive whose entries climb out. |
| CVE-2024-57727 | SimpleHelp | [A file is read](#read) | [`JudgeTest.Files.theRequestMayNotLeaveTheDirectory`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java), [`probes/own-servers`](../probes/own-servers/) | The product has a web server of its own. The agent sees what its socket read, and the path climbs out of the directory of resources. |
| CVE-2024-55956 | Cleo Multiple Products | [A program is started](#program) | [`JudgeTest.Before.isStillTheWordOfAStranger`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The file that is written into the directory of jobs passes, because its name is ordinary. The command in it is refused when the product starts it, for as long as the agent remembers the request, which is ten minutes. |
| CVE-2024-55550 | Mitel MiCollab | [A file is read](#read) | [`JudgeTest.Files.theRequestMayNotLeaveTheDirectory`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | An administrator names the file. A login does not entitle anybody to climb out of the directory. |
| CVE-2024-50623 | Cleo Multiple Products | [A file is written, uploaded or deleted](#write) | [`JudgeTest.Files.theRequestMayNotLeaveTheDirectory`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | A header names the file, and it climbs out with backslashes, to read and to write. |
| CVE-2024-41713 | Mitel MiCollab | [The login and the program read one path in two ways](#misread) | [`mislead_check::steps-behind-a-semicolon`](../rules/cases/mislead_check.toml) | The path climbs out with two dots and a semicolon. |
| CVE-2024-32113 | Apache OFBiz | [Text runs as code in the JVM](#code) | [`ofbiz/38856-java8.sh`](../acceptance/vulhub/ofbiz/38856-java8.sh) | Another path leads to the same page as in CVE-2024-38856, and that passes. The script that the page runs is refused. |
| CVE-2024-28987 | SolarWinds Web Help Desk | [Nobody checks who asks, or what he may do](#who) | [`known_vulnerability::user-in-the-code-of-a-help-desk`](../rules/cases/known_vulnerability.toml) | A user and his password stand in the code of the product. The agent knows both. |
| CVE-2024-28986 | SolarWinds Web Help Desk | [Objects are built from data](#objects) | [`load_code::parameter-names-a-directory`](../rules/cases/load_code.toml) | JSON names the objects. The agent does not watch this library. It refuses the look-up at the attacker that the known objects then do. |
| CVE-2024-27199 | JetBrains TeamCity | [The login and the program read one path in two ways](#misread) | [`JudgeTest.Paths.theClientMayNotShowTheLoginAnotherPage`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The path begins in a directory that is open to everybody and climbs out of it. |
| CVE-2024-21182 | Oracle WebLogic Server | [A look-up fetches code](#lookup) | [`weblogic/21839-java8.sh`](../acceptance/vulhub/weblogic/21839-java8.sh) | As far as known it is the look-up of CVE-2023-21839 by way of another object. |
| CVE-2024-20953 | Oracle Agile Product Lifecycle Management (PLM) | [Objects are built from data](#objects) | [`create_type::object-stream-with-compiled-templates`](../rules/cases/create_type.toml) | The stream is a part of a request of somebody who logged in. |
| CVE-2024-20767 | Adobe ColdFusion | [A file is read](#read) | [`read_elsewhere::name-that-climbs-out-of-the-files`](../rules/cases/read_elsewhere.toml) | The name of the log file climbs out. That the server hands out the token for this without a login is not stopped. |
| CVE-2024-7399 | Samsung MagicINFO 9 Server | [A file is written, uploaded or deleted](#write) | [`write_elsewhere::name-that-climbs-out-of-the-uploads`](../rules/cases/write_elsewhere.toml) | The name of the upload climbs out to the directory of the applications. |
| CVE-2023-47246 | SysAid Server | [A file is written, uploaded or deleted](#write) | [`write_elsewhere::name-that-climbs-out-of-the-uploads`](../rules/cases/write_elsewhere.toml) | A parameter climbs out to the directory of the applications, and the upload is an application. |
| CVE-2023-46748 | F5 BIG-IP Configuration Utility | [A query asks for something else](#query) | [`query_grammar::the-same-from-somebody-who-logged-in`](../rules/cases/query_grammar.toml) | A value from somebody who logged in closes its quote. |
| CVE-2023-45727 | North Grid Proself | [An XML document loads something](#document) | [`read_private::entity-of-a-document-in-the-body`](../rules/cases/read_private.toml) | The document comes from anybody, in a request. |
| CVE-2023-43208 | NextGen Healthcare Mirth Connect | [Objects are built from data](#objects) | [`create_type::xml-with-a-process`](../rules/cases/create_type.toml) | XStream reads the body, and the document names types that start a program. |
| CVE-2023-38205 | Adobe ColdFusion | [The login and the program read one path in two ways](#misread) | [`mislead_check::two-dots-that-a-name-follows`](../rules/cases/mislead_check.toml) | The server leaves out two dots that stand before a name, and the check does not. |
| CVE-2023-38203 | Adobe ColdFusion | [Objects are built from data](#objects) | [`coldfusion/29300-java11.sh`](../acceptance/vulhub/coldfusion/29300-java11.sh) | It is the way of CVE-2023-29300 past its first fix. |
| CVE-2023-38035 | Ivanti Sentry | [A program is started](#program) | [`start_program::call-in-bytes-names-the-program`](../rules/cases/start_program.toml), [`run_script::command-in-a-call-of-hessian`](../rules/cases/run_script.toml) | The message is a call in bytes, and one text in it is the command. |
| CVE-2023-37580 | Synacor Zimbra Collaboration Suite (ZCS) | [Text from a request runs as a script in somebody's browser](#script) | [`page_grammar::value-that-closes-its-attribute`](../rules/cases/page_grammar.toml) | The parameter of a link is shown in a field of a form without being encoded. |
| CVE-2023-35082 | Ivanti Endpoint Manager Mobile (EPMM) and MobileIron Core | [Nobody checks who asks, or what he may do](#who) | [`known_vulnerability::older-address-of-an-interface`](../rules/cases/known_vulnerability.toml) | An older name of the interface stands in the path and needs no login. Nothing uses it any more, so the agent refuses it by its name. |
| CVE-2023-35081 | Ivanti Endpoint Manager Mobile (EPMM) | [A file is written, uploaded or deleted](#write) | [`write_elsewhere::somebody-who-logged-in-climbs-out-too`](../rules/cases/write_elsewhere.toml) | An administrator names the file, and it climbs out of its directory. |
| CVE-2023-35078 | Ivanti Endpoint Manager Mobile (EPMM) | [Nobody checks who asks, or what he may do](#who) | [`known_vulnerability::older-address-of-an-interface`](../rules/cases/known_vulnerability.toml) | An older name of the interface stands in the path and needs no login. Nothing uses it any more, so the agent refuses it by its name. |
| CVE-2023-29298 | Adobe ColdFusion | [The login and the program read one path in two ways](#misread) | [`known_vulnerability::administration-behind-two-slashes`](../rules/cases/known_vulnerability.toml) | The path of the administration begins with two slashes. Ordinary paths do that, too, so this is refused for the product by its name. |
| CVE-2023-27350 | PaperCut MF/NG | [Text runs as code in the JVM](#code) | [`JudgeTest.Code.aScriptFromOutsideStaysOneWhenItRunsLater`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | A page of the installation lets anybody in, and that passes. The script that he then stores is recorded, and the program that it starts is refused. |
| CVE-2023-26359 | Adobe ColdFusion | [Objects are built from data](#objects) | [`coldfusion/29300-java11.sh`](../acceptance/vulhub/coldfusion/29300-java11.sh) | As far as known it is the same reader of XML messages as in CVE-2023-29300. |
| CVE-2023-22527 | Atlassian Confluence Data Center and Server | [Text runs as code in the JVM](#code) | [`write_code::quote-that-is-written-as-a-number`](../rules/cases/write_code.toml), [`JudgeTest.Named.anExpressionLanguageThatStartsAProgramIsStopped`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The parameter ends a text in the expression with a quote that is written as \u0027. OGNL undoes that first, and so does the agent. |
| CVE-2023-22518 | Atlassian Confluence Data Center and Server | [Nobody checks who asks, or what he may do](#who) | [`known_vulnerability::page-that-restores-a-backup`](../rules/cases/known_vulnerability.toml) | A page that restores a backup asks for no login. The product itself never uses that address, so the agent refuses it by its name. |
| CVE-2023-20887 | VMware Aria Operations for Networks | [A program is started](#program) | [`command_grammar::json-goes-on-with-a-command`](../rules/cases/command_grammar.toml) | A field of a remote call, sent over HTTP, goes on with a command. That the web server in front lets the call pass is not stopped. |
| CVE-2023-0669 | Fortra GoAnywhere MFT | [Objects are built from data](#objects) | [`create_type::object-stream-with-compiled-templates`](../rules/cases/create_type.toml) | The stream is encrypted with a key that is the same everywhere. The agent looks at it when it is rebuilt. |
| CVE-2022-47966 | Zoho ManageEngine | [Text runs as code in the JVM](#code) | [`JudgeTest.Named.aStyleSheetThatStartsAProgramIsStopped`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The signature of a login message holds a style sheet that calls a method of Java. A style sheet that starts no program passes: the agent does not look into style sheets. |
| CVE-2022-43939 | Hitachi Vantara Pentaho Business Analytics (BA) Server | [The login and the program read one path in two ways](#misread) | [`KnownVulnerabilitiesTest.aProductIsAskedOnlyWhereItRuns`](../agents/java21/src/test/java/io/ohmyrasp/agent/hook/KnownVulnerabilitiesTest.java) | The path ends in the name of a file that is open to everybody, behind the path of the interface. The agent knows that request by its name. |
| CVE-2022-43769 | Hitachi Vantara Pentaho Business Analytics (BA) Server | [Text runs as code in the JVM](#code) | [`write_code::text-that-becomes-part-of-a-template`](../rules/cases/write_code.toml) | A parameter becomes part of a template that is then read again. |
| CVE-2022-37042 | Synacor Zimbra Collaboration Suite (ZCS) | [A file is written, uploaded or deleted](#write) | [`write_elsewhere::archive-entry-that-climbs-out`](../rules/cases/write_elsewhere.toml) | It is the way of CVE-2022-27925 without a login. That the login is missing passes. |
| CVE-2022-36804 | Atlassian Bitbucket Server and Data Center | [A program is started](#program) | [`SurroundingsTest.belowJavaATextEndsAtAZero`](../agents/java21/src/test/java/io/ohmyrasp/agent/observe/SurroundingsTest.java), [`probes/observed`](../probes/observed/) | A zero in a parameter ends the argument of Git and begins another one, which names a program. The product starts Git by a library that calls the operating system without Java, and the agent watches it. |
| CVE-2022-36537 | ZK Framework AuUploader | [A file is read](#read) | [`JudgeTest.Paths.theClientMayNotChooseAHiddenPageForTheProgram`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | A field of the form for uploads names the page that the server goes on to, and it is a hidden file. |
| CVE-2022-35405 | Zoho ManageEngine | [Objects are built from data](#objects) | [`create_type::object-stream-with-compiled-templates`](../rules/cases/create_type.toml) | The stream stands in an XML-RPC message, in Base64. |
| CVE-2022-33891 | Apache Spark | [A program is started](#program) | [`command_grammar::address-goes-on-with-a-command`](../rules/cases/command_grammar.toml) | A parameter for the name of a user goes on with a command. |
| CVE-2022-29464 | WSO2 Multiple Products | [A file is written, uploaded or deleted](#write) | [`write_elsewhere::name-that-climbs-out-of-the-uploads`](../rules/cases/write_elsewhere.toml), [`write_runnable::upload-with-the-name-of-a-page`](../rules/cases/write_runnable.toml) | The name of a part of the form climbs out to the directory of the applications and is that of a page. |
| CVE-2022-27926 | Synacor Zimbra Collaboration Suite (ZCS) | [Text from a request runs as a script in somebody's browser](#script) | [`page_grammar::script-in-a-text`](../rules/cases/page_grammar.toml) | A page that needs no login shows parameters of the link without encoding them. |
| CVE-2022-27925 | Synacor Zimbra Collaboration Suite (ZCS) | [A file is written, uploaded or deleted](#write) | [`write_elsewhere::archive-entry-that-climbs-out`](../rules/cases/write_elsewhere.toml) | The upload is an archive whose entries climb out of the directory in which it is unpacked. |
| CVE-2022-26352 | dotCMS | [A file is written, uploaded or deleted](#write) | [`write_elsewhere::name-that-climbs-out-of-the-uploads`](../rules/cases/write_elsewhere.toml) | The name of a part of the form climbs out of the directory for temporary files. |
| CVE-2022-26138 | Atlassian Confluence | [Nobody checks who asks, or what he may do](#who) | [`known_vulnerability::user-whom-an-extension-brings-along`](../rules/cases/known_vulnerability.toml) | An extension creates a user with a password that is the same everywhere. The agent knows both. |
| CVE-2022-26134 | Atlassian Confluence Server/Data Center | [Text runs as code in the JVM](#code) | [`write_code::path-of-the-request`](../rules/cases/write_code.toml) | The path of the request is read as an expression. |
| CVE-2022-22954 | VMware Workspace ONE Access and Identity Manager | [Text runs as code in the JVM](#code) | [`write_code::text-that-becomes-part-of-a-template`](../rules/cases/write_code.toml) | A parameter becomes part of a template that is then read again. |
| CVE-2022-21587 | Oracle E-Business Suite | [A file is written, uploaded or deleted](#write) | [`write_elsewhere::archive-entry-that-climbs-out`](../rules/cases/write_elsewhere.toml) | The upload is an archive whose entries climb out of the directory in which it is unpacked. |
| CVE-2022-21445 | Oracle ADF Faces | [Objects are built from data](#objects) | [`create_type::object-stream-with-compiled-templates`](../rules/cases/create_type.toml) | The stream is a part of a request to the pages of the framework. |
| CVE-2022-1040 | Sophos Firewall | [The login and the program read one path in two ways](#misread) | [`known_vulnerability::control-character-in-the-name-of-a-member`](../rules/cases/known_vulnerability.toml) | Two readers of the same JSON disagree about a name that holds a control character. Nobody writes such a name, so the agent refuses it for the product by its name. |
| CVE-2021-45046 | Apache Log4j2 | [A look-up fetches code](#lookup) | [`load_code::header-that-is-logged`](../rules/cases/load_code.toml) | It is the look-up of CVE-2021-44228 by way of another setting of the logger. |
| CVE-2021-44515 | Zoho Desktop Central | [A file is written, uploaded or deleted](#write) | [`write_elsewhere::archive-entry-that-climbs-out`](../rules/cases/write_elsewhere.toml), [`write_elsewhere::name-that-climbs-out-of-the-uploads`](../rules/cases/write_elsewhere.toml) | A directory put before the path gets past the login, and that passes. The file that is then written climbs out of its directory and is refused. |
| CVE-2021-44077 | Zoho ManageEngine ServiceDesk Plus (SDP) / SupportCenter Plus | [A file is written, uploaded or deleted](#write) | [`KnownVulnerabilitiesTest.aProgramIsNoListOfPeople`](../agents/java21/src/test/java/io/ohmyrasp/agent/hook/KnownVulnerabilitiesTest.java) | The upload has the name of a program that the product itself starts later. A list of people is no program, so the agent refuses the upload by the page and the name of the file. |
| CVE-2021-40539 | Zoho ManageEngine | [The login and the program read one path in two ways](#misread) | [`JudgeTest.Paths.theClientMayNotShowTheLoginAnotherPage`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The path holds a step that leads nowhere, and the filter for the login then does not know it. |
| CVE-2021-39144 | XStream | [Objects are built from data](#objects) | [`create_type::xml-with-a-process`](../rules/cases/create_type.toml) | XStream reads the body, and the document names types that start a program. |
| CVE-2021-38163 | SAP NetWeaver | [A file is written, uploaded or deleted](#write) | [`write_runnable::upload-with-the-name-of-a-page`](../rules/cases/write_runnable.toml) | The upload has the name of a page. |
| CVE-2021-35587 | Oracle Fusion Middleware | [Objects are built from data](#objects) | [`create_type::object-stream-with-compiled-templates`](../rules/cases/create_type.toml) | The stream is a part of a request without a login. |
| CVE-2021-35464 | ForgeRock Access Management (AM) | [Objects are built from data](#objects) | [`create_type::object-stream-with-compiled-templates`](../rules/cases/create_type.toml) | The stream stands in a parameter, in Base64. |
| CVE-2021-27860 | FatPipe WARP, IPVPN and MPVPN | [A file is written, uploaded or deleted](#write) | [`write_runnable::upload-with-the-name-of-a-page`](../rules/cases/write_runnable.toml), [`write_elsewhere::name-that-climbs-out-of-the-uploads`](../rules/cases/write_elsewhere.toml) | The upload may go anywhere. The public attack writes a page. |
| CVE-2021-26828 | OpenPLC ScadaBR | [A file is written, uploaded or deleted](#write) | [`write_runnable::somebody-who-logged-in-names-a-page-where-no-code-expects-one`](../rules/cases/write_runnable.toml) | Somebody who logged in uploads a page where the product expects an image. |
| CVE-2021-26086 | Atlassian Jira Server and Data Center | [A file is read](#read) | [`mislead_check::hidden-file-behind-a-semicolon`](../rules/cases/mislead_check.toml) | The server goes on to a page that the path names, and a semicolon hides that it is a file that no client may ask for. |
| CVE-2021-26085 | Atlassian Confluence Server | [A file is read](#read) | [`mislead_check::hidden-file-behind-a-semicolon`](../rules/cases/mislead_check.toml) | The server goes on to a page that the path names, and a semicolon hides that it is a file that no client may ask for. |
| CVE-2021-26084 | Atlassian Confluence Server and Data Center | [Text runs as code in the JVM](#code) | [`write_code::quote-that-is-written-as-a-number`](../rules/cases/write_code.toml), [`JudgeTest.Named.anExpressionLanguageThatStartsAProgramIsStopped`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The parameter ends a text in the expression with a quote that is written as \u0027. OGNL undoes that first, and so does the agent. |
| CVE-2021-22502 | Micro Focus Operation Bridge Reporter (OBR) | [A program is started](#program) | [`command_grammar::json-goes-on-with-a-command`](../rules/cases/command_grammar.toml) | The name of the user, in the JSON body of a login, goes on with a command. |
| CVE-2021-22005 | VMware vCenter Server | [A file is written, uploaded or deleted](#write) | [`write_elsewhere::file-of-the-operating-system`](../rules/cases/write_elsewhere.toml) | A parameter climbs out to the directory in which the machine keeps its jobs. |
| CVE-2021-21985 | VMware vCenter Server | [A look-up fetches code](#lookup) | [`JudgeTest.Before.isStillTheWordOfAStranger`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | Several requests set up a call one after another. The last one starts a look-up whose address an earlier one brought. |
| CVE-2021-21972 | VMware vCenter Server | [A file is written, uploaded or deleted](#write) | [`write_elsewhere::archive-entry-that-climbs-out`](../rules/cases/write_elsewhere.toml) | The upload is an archive whose entries climb out of the directory in which it is unpacked. |
| CVE-2021-20124 | DrayTek VigorConnect | [A file is read](#read) | [`read_elsewhere::name-that-climbs-out-of-the-files`](../rules/cases/read_elsewhere.toml) | The name of the file, given to a servlet for pages, climbs out of its directory. |
| CVE-2021-20123 | DrayTek VigorConnect | [A file is read](#read) | [`read_elsewhere::name-that-climbs-out-of-the-files`](../rules/cases/read_elsewhere.toml) | The name of the file, given to a servlet for downloads, climbs out of its directory. |
| CVE-2021-20023 | SonicWall Email Security | [A file is read](#read) | [`JudgeTest.Files.theRequestMayNotLeaveTheDirectory`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | A parameter names the file to download, and it climbs out of its directory. |
| CVE-2021-20022 | SonicWall Email Security | [A file is written, uploaded or deleted](#write) | [`write_elsewhere::archive-entry-that-climbs-out`](../rules/cases/write_elsewhere.toml) | An administrator uploads an archive with pictures for the login page. Its entries climb out, and one of them is a page. |
| CVE-2021-1498 | Cisco HyperFlex HX | [A program is started](#program) | [`command_grammar::form-field-goes-on-with-a-command`](../rules/cases/command_grammar.toml) | A field of a form goes on with a command. The product runs it from its Java server. |
| CVE-2020-15505 | Ivanti MobileIron Multiple Products | [Objects are built from data](#objects) | [`JudgeTest.Paths.theClientMayNotShowTheLoginAnotherPage`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The path holds a dot and a semicolon, so that the web server in front does not know the service behind it. |
| CVE-2020-14750 | Oracle WebLogic Server | [The login and the program read one path in two ways](#misread) | [`JudgeTest.Paths.theClientMayNotShowTheLoginAnotherPage`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | This is CVE-2020-14882 once more, with the encoded steps written in capitals. |
| CVE-2020-14644 | Oracle WebLogic Server | [Objects are built from data](#objects) | [`JudgeTest.Named.codeMadeWhileTheProgramRanIsStopped`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The stream comes over T3 and brings along a class of its own. What a class does that was made at run time is refused. |
| CVE-2020-10189 | Zoho ManageEngine | [Objects are built from data](#objects) | [`create_type::object-stream-outside-a-request`](../rules/cases/create_type.toml) | The stream lies in a file that an earlier request uploaded. A stream is judged by what it builds, wherever it comes from. |
| CVE-2020-7796 | Synacor Zimbra Collaboration Suite | [The server connects where a client sends it](#address) | [`connect_inside::address-of-this-machine`](../rules/cases/connect_inside.toml) | The client has a page of an extension fetch an address, and the harm is in the ports of the same machine. |
| CVE-2020-5902 | F5 BIG-IP | [The login and the program read one path in two ways](#misread) | [`mislead_check::steps-behind-a-semicolon`](../rules/cases/mislead_check.toml) | The path climbs out of the login page with two dots and a semicolon. |
| CVE-2020-5410 | VMware Tanzu Spring Cloud Configuration (Config) Server | [A file is read](#read) | [`read_elsewhere::steps-that-are-encoded-twice`](../rules/cases/read_elsewhere.toml) | The label of a configuration climbs out, encoded twice. |
| CVE-2020-4430 | IBM Data Risk Manager | [A file is read](#read) | [`read_private::json-is-a-file-of-the-machine`](../rules/cases/read_private.toml) | The name of the log file stands in a JSON body and leads out of the directory of logs. |
| CVE-2020-4428 | IBM Data Risk Manager | [A program is started](#program) | [`command_grammar::value-is-an-option-that-starts-a-program`](../rules/cases/command_grammar.toml) | A field for the addresses to scan holds an option of the scanner that runs a script. |
| CVE-2020-4006 | VMware Multiple Products | [A program is started](#program) | [`command_grammar::form-field-goes-on-with-a-command`](../rules/cases/command_grammar.toml) | A field of a form for administrators goes on with a command. |
| CVE-2020-2883 | Oracle WebLogic Server | [Objects are built from data](#objects) | [`JudgeTest.Named.anObjectStreamThatStartsAProgramIsStopped`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | It is another chain of Coherence, and the same answer holds. |
| CVE-2020-2555 | Oracle Multiple Products | [Objects are built from data](#objects) | [`JudgeTest.Named.anObjectStreamThatStartsAProgramIsStopped`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The stream holds objects of Coherence. The agent needs no list of them: no code on the way says that it starts a program. |
| CVE-2020-2551 | Oracle Fusion Middleware | [A look-up fetches code](#lookup) | [`weblogic/21839-java8.sh`](../acceptance/vulhub/weblogic/21839-java8.sh) | The stream comes over IIOP and has the server look up a name at the attacker. It is the look-up that the script for CVE-2023-21839 shows. |
| CVE-2020-1956 | Apache Kylin | [A program is started](#program) | [`command_grammar::address-goes-on-with-a-command`](../rules/cases/command_grammar.toml) | The name of a project and settings that the client set go on with a command. |
| CVE-2019-11581 | Atlassian Jira Server and Data Center | [Text runs as code in the JVM](#code) | [`JudgeTest.Code.aScriptFromOutsideStaysOneWhenItRunsLater`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The text of a form becomes a template that runs when a mail is sent. The program that it starts is refused then. |
| CVE-2019-11580 | Atlassian Crowd and Crowd Data Center | [Text runs as code in the JVM](#code) | [`known_vulnerability::upload-of-a-plug-in-without-a-login`](../rules/cases/known_vulnerability.toml) | A page that takes plug-ins asks for no login. Nobody uses it, so the agent refuses it by its name. |
| CVE-2019-9670 | Synacor Zimbra Collaboration Suite (ZCS) | [An XML document loads something](#document) | [`read_private::entity-of-a-document-in-the-body`](../rules/cases/read_private.toml) | The document is the body of a request to the Autodiscover servlet. |
| CVE-2019-9621 | Synacor Zimbra Collaboration Suite (ZCS) | [The server connects where a client sends it](#address) | [`connect_inside::address-of-this-machine`](../rules/cases/connect_inside.toml) | The client has the proxy of the product fetch a page for administrators from a port of the same machine. |
| CVE-2019-7238 | Sonatype Nexus Repository Manager | [Text runs as code in the JVM](#code) | [`JudgeTest.Code.theRequestMayNotWriteAProgram`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The JSON body holds an expression that is run as a filter. The script for the product did not get as far as the attack in its last recorded run. |
| CVE-2019-3398 | Atlassian Confluence Server and Data Center | [A file is written, uploaded or deleted](#write) | [`write_runnable::somebody-who-logged-in-names-a-page-where-no-code-expects-one`](../rules/cases/write_runnable.toml), [`write_elsewhere::somebody-who-logged-in-climbs-out-too`](../rules/cases/write_elsewhere.toml) | The name of an attachment climbs out of the directory in which all attachments are collected. |
| CVE-2019-3396 | Atlassian Confluence Server and Data Server | [A file is read](#read) | [`read_elsewhere::address-that-is-a-file`](../rules/cases/read_elsewhere.toml), [`run_script::script-that-another-server-answers-with`](../rules/cases/run_script.toml) | A parameter names the template. It is a file of the machine, or it comes from a server of the attacker. |
| CVE-2019-2725 | Oracle WebLogic Server | [Objects are built from data](#objects) | [`start_program::document-in-the-body-builds-a-process`](../rules/cases/start_program.toml) | It is the same kind of document as in CVE-2017-10271, sent to another address of the server. |
| CVE-2019-2616 | Oracle BI Publisher (Formerly XML Publisher) | [An XML document loads something](#document) | [`read_private::entity-of-a-document-in-the-body`](../rules/cases/read_private.toml) | Oracle does not name the flaw. As far as known, the report service reads an entity out of the request body. |
| CVE-2019-0344 | SAP Commerce Cloud | [Objects are built from data](#objects) | [`create_type::object-stream-with-compiled-templates`](../rules/cases/create_type.toml) | The stream is the body of a request. |
| CVE-2018-18809 | TIBCO JasperReports | [A file is read](#read) | [`JudgeTest.Files.theRequestMayNotLeaveTheDirectory`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The name of a resource begins like a package of the library and then climbs out. |
| CVE-2018-15961 | Adobe ColdFusion | [A file is written, uploaded or deleted](#write) | [`write_runnable::upload-with-the-name-of-a-page`](../rules/cases/write_runnable.toml), [`write_runnable::upload-with-the-name-of-a-page-in-another-language`](../rules/cases/write_runnable.toml) | The page of the public attack ends in .jsp, and a page in the language of the product in .cfm. |
| CVE-2018-5430 | TIBCO JasperReports | [A file is read](#read) | [`JudgeTest.Paths.theClientMayNotChooseAHiddenPageForTheProgram`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | A parameter names the page that the server goes on to, and it is a file that no client may ask for. |
| CVE-2018-4939 | Adobe ColdFusion | [Objects are built from data](#objects) | [`create_type::object-stream-outside-a-request`](../rules/cases/create_type.toml) | As far as known the stream comes over RMI. It is judged where it is rebuilt. |
| CVE-2018-2628 | Oracle WebLogic Server | [Objects are built from data](#objects) | [`create_type::object-stream-outside-a-request`](../rules/cases/create_type.toml) | The stream comes over T3 and names an object that calls the attacker over RMI. The script for this product runs on Java 6, where the agent does not run. |
| CVE-2018-2380 | SAP Customer Relationship Management (CRM) | [A file is written, uploaded or deleted](#write) | [`write_runnable::somebody-who-logged-in-names-a-page-where-no-code-expects-one`](../rules/cases/write_runnable.toml) | An administrator sets the path of the log file to a page and then has a line with code logged. |
| CVE-2018-0147 | Cisco Secure Access Control System (ACS) | [Objects are built from data](#objects) | [`create_type::object-stream-outside-a-request`](../rules/cases/create_type.toml) | The vendor does not say how the stream gets in. It is judged where it is rebuilt. |
| CVE-2017-1000486 | Primetek Primefaces Application | [Text runs as code in the JVM](#code) | [`RequestTest.whatAClientEncryptedIsTheClientsToo`](../agents/java21/src/test/java/io/ohmyrasp/agent/hook/RequestTest.java), [`write_code::text-that-becomes-part-of-a-template`](../rules/cases/write_code.toml) | The expression is encrypted with a password that is the same everywhere. What the program decrypts still counts as the client's. |
| CVE-2017-12637 | SAP NetWeaver | [A file is read](#read) | [`JudgeTest.Files.theRequestMayNotLeaveTheDirectory`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The query is two dots, and the answer lists the directory above. |
| CVE-2017-12617 | Apache Tomcat | [A file is written, uploaded or deleted](#write) | [`write_runnable::put-with-a-slash-behind-the-page`](../rules/cases/write_runnable.toml) | It is the way of CVE-2017-12615 with a slash behind the name. |
| CVE-2017-12149 | Red Hat JBoss Application Server | [Objects are built from data](#objects) | [`create_type::object-stream-with-compiled-templates`](../rules/cases/create_type.toml) | The case is sent to the address of this attack. The script for this product runs on Java 7, where the agent does not run. |
| CVE-2017-10271 | Oracle WebLogic Server | [Objects are built from data](#objects) | [`start_program::document-in-the-body-builds-a-process`](../rules/cases/start_program.toml) | The case is this attack: an XML document that calls a constructor and a method. The script for this product runs on Java 6, where the agent does not run. |
| CVE-2017-6327 | Symantec Messaging Gateway | [A program is started](#program) | [`command_grammar::the-same-from-somebody-who-logged-in`](../rules/cases/command_grammar.toml) | A field for the name of a backup goes on with a command. The login that it needs could be passed, too, and that is not stopped. |
| CVE-2017-3506 | Oracle WebLogic Server | [Objects are built from data](#objects) | [`start_program::document-in-the-body-builds-a-process`](../rules/cases/start_program.toml) | It is the same document at the same address as in CVE-2017-10271. |
| CVE-2016-9563 | SAP NetWeaver | [An XML document loads something](#document) | [`JudgeTest.Documents.aDocumentTheRequestSentMayNotReachForAnything`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The document comes from somebody who logged in. A login does not entitle anybody to files of the machine. |
| CVE-2016-8735 | Apache Tomcat | [Objects are built from data](#objects) | [`create_type::object-stream-outside-a-request`](../rules/cases/create_type.toml) | The stream comes over the port for remote management, in place of a password. |
| CVE-2016-3976 | SAP NetWeaver | [A file is read](#read) | [`JudgeTest.Files.theRequestMayNotLeaveTheDirectory`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The name of a crash file climbs out with backslashes, which count like slashes. |
| CVE-2016-3427 | Oracle Java SE and JRockit | [Objects are built from data](#objects) | [`create_type::object-stream-outside-a-request`](../rules/cases/create_type.toml) | The stream comes over the port for remote management, in place of a password. |
| CVE-2016-3088 | Apache ActiveMQ | [A file is written, uploaded or deleted](#write) | [`write_runnable::webdav-moves-an-image-to-a-page`](../rules/cases/write_runnable.toml) | The client moves its own file to the name of a page. The script for this product runs on Java 7, where the agent does not run. |
| CVE-2016-2386 | SAP NetWeaver | [A query asks for something else](#query) | [`query_grammar::name-that-closes-its-quote`](../rules/cases/query_grammar.toml) | A value in a SOAP message closes its quote. |
| CVE-2015-7450 | IBM WebSphere Application Server and Server Hypervisor Edition | [Objects are built from data](#objects) | [`create_type::object-stream-with-compiled-templates`](../rules/cases/create_type.toml) | The stream stands in a SOAP message and holds objects of Commons Collections. |
| CVE-2015-4852 | Oracle WebLogic Server | [Objects are built from data](#objects) | [`create_type::object-stream-outside-a-request`](../rules/cases/create_type.toml) | The stream comes over T3, a protocol of the server, and holds objects of Commons Collections. |
| CVE-2015-4068 | Arcserve Unified Data Protection (UDP) | [A file is read](#read) | [`read_elsewhere::name-that-climbs-out-of-the-files`](../rules/cases/read_elsewhere.toml) | The name of a report, given to two servlets, climbs out of its directory. |
| CVE-2015-0666 | Cisco Prime Data Center Network Manager (DCNM) | [A file is read](#read) | [`JudgeTest.Files.theRequestMayNotLeaveTheDirectory`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The name of the file, given to a servlet for downloads, climbs out of its directory. |
| CVE-2013-2251 | Apache Struts | [Text runs as code in the JVM](#code) | [`write_code::name-of-a-parameter`](../rules/cases/write_code.toml) | The name of a parameter holds the expression. |
| CVE-2013-0632 | Adobe ColdFusion | [Nobody checks who asks, or what he may do](#who) | [`known_vulnerability::empty-password-of-an-administrator`](../rules/cases/known_vulnerability.toml) | An empty password lets anybody in. The agent knows that request by its name. What he does afterwards is what the product offers. |
| CVE-2013-0625 | Adobe ColdFusion | [Nobody checks who asks, or what he may do](#who) | [`known_vulnerability::empty-password-of-an-administrator`](../rules/cases/known_vulnerability.toml) | With an empty password the product lets everybody into its administration. The agent knows that request by its name. |
| CVE-2012-0391 | Apache Struts 2 | [Text runs as code in the JVM](#code) | [`write_code::calls-that-open-the-sandbox-of-the-framework`](../rules/cases/write_code.toml) | A value that is no number is read as an expression. |
| CVE-2010-2861 | Adobe ColdFusion | [A file is read](#read) | [`read_elsewhere::language-that-climbs-out`](../rules/cases/read_elsewhere.toml) | The language that the login page is asked for climbs out of the directory of languages. The script for this product runs on Java 6, where the agent does not run. |
| CVE-2010-1871 | Red Hat JBoss Seam 2 | [Text runs as code in the JVM](#code) | [`write_code::text-that-becomes-part-of-a-template`](../rules/cases/write_code.toml) | A parameter names the page to go on to and holds an expression. |
| CVE-2010-1428 | Red Hat JBoss | [A secret lies open](#secret) | [`known_vulnerability::another-method-for-the-pages-of-jboss`](../rules/cases/known_vulnerability.toml) | A request with another method gets past the login and is shown what the page is for. The agent knows that request by its name. |
| CVE-2010-0738 | Red Hat JBoss | [Nobody checks who asks, or what he may do](#who) | [`known_vulnerability::another-method-for-the-console-of-jboss`](../rules/cases/known_vulnerability.toml) | A request with another method gets past the login. The agent knows that request by its name. A page that a managed bean then writes would be refused as well. |
| CVE-2009-3960 | Adobe BlazeDS | [An XML document loads something](#document) | [`read_private::entity-of-a-document-in-the-body`](../rules/cases/read_private.toml) | The message that a Flash program sends is an XML document, and the entity in it names a file of the machine. |
| CVE-2006-1547 | Apache Struts 1 | [Data reaches a setting](#settings) | [`known_vulnerability::field-that-reaches-into-the-reader-of-uploads`](../rules/cases/known_vulnerability.toml) | The name of a form field leads to the object that reads uploads and breaks it. No program asks for such a field, so the agent refuses it by its name. |

<a id="answer-partly"></a>

### Stopped in one way and not in another

| Vulnerability | Product | Card | Shown by | Remark |
|---|---|---|---|---|
| CVE-2026-120705 | OSGeo GeoServer | [An XML document loads something](#document) | [`JudgeTest.Documents.aDocumentTheRequestSentMayNotReachForAnything`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The request puts an inclusion of a file into a stored query. The agent stops it while it remembers that request, which is ten minutes. Later nothing tells who wrote the query, and only secrets of the machine are still refused. |
| CVE-2024-48248 | NAKIVO Backup and Replication | [A file is read](#read) | [`read_private::json-is-a-file-of-the-machine`](../rules/cases/read_private.toml) | The JSON body names the whole path of an image. Files of the machine and files with secrets are refused. Any other file of the product is only recorded, because the agent does not know its login. |
| CVE-2024-4040 | CrushFTP | [Text runs as code in the JVM](#code) | [`read_private::text-with-a-file-in-it`](../rules/cases/read_private.toml) | A text of the client that names a file to include becomes part of the answer. Files of the machine are refused. The product's own files, named without their directory, pass. |
| CVE-2022-28810 | Zoho ManageEngine | [A program is started](#program) | [`command_grammar::form-field-goes-on-with-a-command`](../rules/cases/command_grammar.toml), [`JudgeTest.Commands.peopleWhoAreLetInMayHandInAWholeScriptButNotExtendTheProgramsOwn`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | A password that goes on with a command is refused. A whole script from an administrator is only recorded, because the product offers him that. |
| CVE-2021-21973 | VMware vCenter Server and Cloud Foundation | [The server connects where a client sends it](#address) | [`connect_private::only-the-host-is-from-the-request`](../rules/cases/connect_private.toml) | The client names the machine alone. One in the private network is refused when the agent knows that nobody is logged in, and is recorded otherwise. The server itself, named like that, is only recorded. |
| CVE-2019-1003030 | Jenkins Matrix Project Plugin | [Text runs as code in the JVM](#code) | [`write_code::script-of-somebody-who-is-not-logged-in`](../rules/cases/write_code.toml) | The script of somebody without a login is refused. From somebody who logged in and may not write scripts it is only recorded: the agent does not know what the product allows him. |
| CVE-2019-1003029 | Jenkins Script Security Plugin | [Text runs as code in the JVM](#code) | [`write_code::script-of-somebody-who-is-not-logged-in`](../rules/cases/write_code.toml) | The script of somebody without a login is refused. From somebody who logged in and may not write scripts it is only recorded: the agent does not know what the product allows him. |
| CVE-2019-8394 | Zoho ManageEngine | [A file is written, uploaded or deleted](#write) | [`write_runnable::upload-with-the-name-of-a-page`](../rules/cases/write_runnable.toml) | An upload with the name of a page of the server is refused. An HTML page passes, because it runs in the browser. |
| CVE-2018-14667 | Red Hat JBoss RichFaces Framework | [Text runs as code in the JVM](#code) | [`JudgeTest.Named.anExpressionLanguageThatStartsAProgramIsStopped`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The expression stands packed in a stream of objects in the path. The program that it starts is refused. Whether the agent finds an expression there that starts none, no test shows. |
| CVE-2013-4810 | Hewlett Packard (HP) ProCurve Manager (PCM), PCM+, Identity Driven Manager (IDM), and Application Lifecycle Management | [Objects are built from data](#objects) | [`create_type::object-stream-with-compiled-templates`](../rules/cases/create_type.toml) | A stream with a chain of objects that starts a program is refused. The usual attack instead calls a managed bean that installs an application from an address, and no test shows that for this protocol. |
| CVE-2010-5326 | SAP NetWeaver | [A program is started](#program) | [`run_script::parameter-is-the-script`](../rules/cases/run_script.toml) | The servlet runs a command that a parameter holds, and that is refused. It can also create a user, and that passes. |

<a id="answer-recorded"></a>

### Only recorded

| Vulnerability | Product | Card | Shown by | Remark |
|---|---|---|---|---|
| CVE-2026-138442 | ServiceNow AI Platform | [Text runs as code in the JVM](#code) | [`JudgeTest.Code.aServerMayBeAskedInAProgrammingLanguage`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | As far as known it is a whole script again, as in CVE-2024-4879. |
| CVE-2026-15409 | SonicWall SMA1000 Appliances | [The server connects where a client sends it](#address) | [`connect_inside::only-the-host-is-from-the-request`](../rules/cases/connect_inside.toml) | The client names a machine and a port and no address. Whoever names only the machine is recorded, because programs often call themselves by a name that the client said. |
| CVE-2025-61884 | Oracle E-Business Suite | [The server connects where a client sends it](#address) | [`JudgeTest.Connections.aStrangerMayNotReachIntoThePrivateNetwork`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The address names a machine of the private network. The agent does not know the login of this product, and refuses that only to a client that is known to be a stranger. |
| CVE-2025-34026 | Versa Concerto | [Nobody checks who asks, or what he may do](#who) | [`read_memory::neighbour-asks-for-the-memory`](../rules/cases/read_memory.toml) | The web server in front lets addresses pass that show what is in the memory. For the program that server is the client, so the agent only records it. |
| CVE-2024-5217 | ServiceNow Utah, Vancouver, and Washington DC Now Platform | [Text runs as code in the JVM](#code) | [`JudgeTest.Code.aServerMayBeAskedInAProgrammingLanguage`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | It is the way of CVE-2024-4879 past its fix. |
| CVE-2024-4879 | ServiceNow Utah, Vancouver, and Washington DC Now Platform | [Text runs as code in the JVM](#code) | [`JudgeTest.Code.aServerMayBeAskedInAProgrammingLanguage`](../core/src/test/java/io/ohmyrasp/agent/core/JudgeTest.java) | The parameter holds a whole script. The agent does not know the login of this product and only records it. A program that the script starts is refused. |

<a id="answer-none"></a>

### Not stopped

| Vulnerability | Product | Card | Why |
|---|---|---|---|
| CVE-2026-156441 | Quantum CatDV | [Nobody checks who asks, or what he may do](#who) | A page creates users without asking who wants them. |
| CVE-2026-152654 | SonicWall SMA1000 Appliances | [Nobody checks who asks, or what he may do](#who) | An interface of the management console can be reached on a way that does not ask for a login. What it then does is what it is for. |
| CVE-2026-136858 | JetBrains TeamCity | [Nobody checks who asks, or what he may do](#who) | Whoever says he is a known build agent is believed. |
| CVE-2026-133146 | Ping Identity PingAM | [The login and the program read one path in two ways](#misread) | A new user gets a name that the product takes for one of its own. |
| CVE-2026-105133 | AhsayCBS | [Nobody checks who asks, or what he may do](#who) | As far as known the product compares a password with something that it computes from a number of the client. |
| CVE-2026-86934 | Claris FileMaker Server | [Nobody checks who asks, or what he may do](#who) | A header of the request says that it has the right to ask, and the product believes it. The interface that this opens does what it was made for. |
| CVE-2026-82329 | JFrog Artifactory | [Nobody checks who asks, or what he may do](#who) | The vendor says only that anybody can become an administrator. |
| CVE-2026-76460 | Cisco Identity Services Engine | [Nobody checks who asks, or what he may do](#who) | An address does not ask for a login. |
| CVE-2026-48558 | SimpleHelp | [Nobody checks who asks, or what he may do](#who) | The product does not check the signature of a token. |
| CVE-2026-46817 | Oracle E-Business Suite | [Nobody checks who asks, or what he may do](#who) | A part of the product does not ask for a login. The vendor says no more. |
| CVE-2026-42018 | JFrog Artifactory | [Nobody checks who asks, or what he may do](#who) | The product hands out a token to a client without a login. |
| CVE-2026-42016 | JFrog Artifactory | [Nobody checks who asks, or what he may do](#who) | The product looks who signed a token and not what the token allows. |
| CVE-2026-41225 | F5 BIG-IP | [A program is started](#program) | Somebody with many rights creates a job that runs a command. As far as known a native program runs it. |
| CVE-2026-35273 | Oracle PeopleSoft Enterprise PeopleTools | [Nobody checks who asks, or what he may do](#who) | A part of the product does not ask for a login. The vendor says no more. |
| CVE-2026-22769 | Dell RecoverPoint for Virtual Machines | [Nobody checks who asks, or what he may do](#who) | The password of Tomcat's manager is the same everywhere. Who knows it may upload an application, because that is what the manager is for. |
| CVE-2026-18577 | N-able N-central | [Nobody checks who asks, or what he may do](#who) | It is the way of CVE-2026-18556 past its fix. |
| CVE-2026-18556 | N-able N-central | [Nobody checks who asks, or what he may do](#who) | Another way into the product does not ask for a login. |
| CVE-2026-5430 | WSO2 Multiple Products | [Nobody checks who asks, or what he may do](#who) | The product accepts a token that is signed in a way it does not know. |
| CVE-2025-66376 | Synacor Zimbra Collaboration Suite (ZCS) | [A stored text, or the page itself, brings a script into somebody's browser](#stored-script) | A mail is shown without being cleaned. |
| CVE-2025-54309 | CrushFTP | [Nobody checks who asks, or what he may do](#who) | The product believes a message of another protocol without looking at its proof. |
| CVE-2025-48700 | Synacor Zimbra Collaboration Suite (ZCS) | [A stored text, or the page itself, brings a script into somebody's browser](#stored-script) | A mail is shown without being cleaned. |
| CVE-2025-47729 | TeleMessage TM SGNL | [A secret lies open](#secret) | The server keeps readable copies of messages, other than promised. That is no operation. |
| CVE-2025-40602 | SonicWall SMA1000 appliance | [Nobody checks who asks, or what he may do](#who) | The attacker is on the machine already, and a program of it does not ask what he may do. |
| CVE-2025-31161 | CrushFTP | [Nobody checks who asks, or what he may do](#who) | A signed request is believed before the signature is looked at. |
| CVE-2025-27915 | Synacor Zimbra Collaboration Suite (ZCS) | [A stored text, or the page itself, brings a script into somebody's browser](#stored-script) | A calendar in a mail is shown without being encoded. |
| CVE-2025-4427 | Ivanti Endpoint Manager Mobile (EPMM) | [Nobody checks who asks, or what he may do](#who) | The page is reached without a login. The expression that the request then brings is CVE-2025-4428, and that is refused. |
| CVE-2024-57726 | SimpleHelp | [Nobody checks who asks, or what he may do](#who) | Somebody with few rights creates a key with many. The product's own code does that. |
| CVE-2024-39717 | Versa Director | [A file is written, uploaded or deleted](#write) | An administrator uploads a file that ends in .png and holds code. The agent sees an ordinary image being stored. |
| CVE-2024-27443 | Synacor Zimbra Collaboration Suite (ZCS) | [A stored text, or the page itself, brings a script into somebody's browser](#stored-script) | A header of a mail is shown without being encoded. |
| CVE-2024-25608 | Liferay Portal and DXP | [Another site uses somebody's browser](#led-elsewhere) | The server sends the browser to an address that the client named. |
| CVE-2023-46747 | F5 BIG-IP Configuration Utility | [The login and the program read one path in two ways](#misread) | The web server in front and the Java server disagree where a request ends. The agent sees only what arrives. |
| CVE-2023-45648 | Apache Tomcat | [The login and the program read one path in two ways](#misread) | The server takes one request for two. The agent sees both as requests. |
| CVE-2023-44487 | IETF HTTP/2 | [Work without end](#work) | The client opens requests and takes them back. The agent does not count requests. |
| CVE-2023-27351 | PaperCut NG/MF | [Nobody checks who asks, or what he may do](#who) | A filter for the login decides wrongly. No operation tells. |
| CVE-2023-2533 | PaperCut NG/MF | [Another site sends a request in somebody's name](#forged) | A page of the attacker opens links that change settings and store a script. The agent takes a link for the wish of whoever follows it, and the script runs later, when somebody prints. |
| CVE-2022-3236 | Sophos Firewall | [Text runs as code in the JVM](#code) | The Java part passes the values on to a script in Perl, as far as known, and that runs them. |
| CVE-2022-1388 | F5 BIG-IP | [The login and the program read one path in two ways](#misread) | A header is taken away on the way between two servers, and the second takes the client for one of its own machine. The command that follows is run by a native program. |
| CVE-2021-37415 | Zoho ManageEngine ServiceDesk Plus (SDP) | [Nobody checks who asks, or what he may do](#who) | A few addresses do not ask for a login. |
| CVE-2021-26829 | OpenPLC ScadaBR | [A stored text, or the page itself, brings a script into somebody's browser](#stored-script) | A setting is shown without being encoded. |
| CVE-2021-22986 | F5 BIG-IP and BIG-IQ Centralized Management | [Nobody checks who asks, or what he may do](#who) | An empty token gets past the login. The command that follows is run by a native program. |
| CVE-2021-22506 | Micro Focus Access Manager | [A secret lies open](#secret) | A setting makes the product show too much. |
| CVE-2021-21975 | VMware vRealize Operations Manager API | [The server connects where a client sends it](#address) | The server connects to a machine of the attacker and brings its own password along. A connection to a server elsewhere is ordinary. |
| CVE-2021-20021 | SonicWall Email Security | [Nobody checks who asks, or what he may do](#who) | A request creates an administrator without a login. That is what the interface is for. |
| CVE-2020-14864 | Oracle Intelligence Enterprise Edition | [A file is read](#read) | The servlet hands the request to a native program, and that opens the file. |
| CVE-2020-6287 | SAP NetWeaver | [Nobody checks who asks, or what he may do](#who) | A page of the installation creates an administrator without asking who wants him. That is what the page is for. |
| CVE-2020-6207 | SAP Solution Manager | [A program is started](#program) | The server hands the script to agents on other machines, and they run it. An agent of ours in them sees only the word of their own server. |
| CVE-2020-4427 | IBM Data Risk Manager | [Nobody checks who asks, or what he may do](#who) | The product believes a request that says a login took place elsewhere. |
| CVE-2018-6882 | Synacor Zimbra Collaboration Suite (ZCS) | [A stored text, or the page itself, brings a script into somebody's browser](#stored-script) | A header of an attachment is shown without being encoded. |
| CVE-2016-2388 | SAP NetWeaver | [A secret lies open](#secret) | A page shows the names of users. |
| CVE-2015-5317 | Jenkins User Interface (UI) | [A secret lies open](#secret) | A page shows names to people who may not see them. |
| CVE-2015-4902 | Oracle Java SE | [Not in a server](#outside) | A program from a page leaves its sandbox on the client. No server takes part. |
| CVE-2015-2590 | Oracle Java SE | [Not in a server](#outside) | A program from a page leaves its sandbox on the client. No server takes part. |
| CVE-2013-2465 | Oracle Java SE | [Not in a server](#outside) | A program from a page leaves its sandbox on the client. No server takes part. |
| CVE-2013-2423 | Oracle Java Runtime Environment (JRE) | [Not in a server](#outside) | A program from a page leaves its sandbox on the client. No server takes part. |
| CVE-2013-0631 | Adobe ColdFusion | [A secret lies open](#secret) | The vendor says only that something is shown. |
| CVE-2013-0431 | Oracle Java Runtime Environment (JRE) | [Not in a server](#outside) | A program from a page leaves its sandbox on the client. No server takes part. |
| CVE-2013-0422 | Oracle Java Runtime Environment (JRE) | [Not in a server](#outside) | A program from a page leaves its sandbox on the client. No server takes part. |
| CVE-2012-5076 | Oracle Java SE | [Not in a server](#outside) | A program from a page leaves its sandbox on the client. No server takes part. |
| CVE-2012-4681 | Oracle Java SE | [Not in a server](#outside) | A program from a page leaves its sandbox on the client. No server takes part. |
| CVE-2012-1723 | Oracle Java SE | [Not in a server](#outside) | A program from a page leaves its sandbox on the client. No server takes part. |
| CVE-2012-0518 | Oracle Fusion Middleware | [Another site uses somebody's browser](#led-elsewhere) | The server sends the browser to an address that the client named. |
| CVE-2012-0507 | Oracle Java SE | [Not in a server](#outside) | A program from a page leaves its sandbox on the client. No server takes part. |
| CVE-2011-3544 | Oracle Java SE JDK and JRE | [Not in a server](#outside) | A program from a page leaves its sandbox on the client. No server takes part. |
| CVE-2010-0840 | Oracle Java Runtime Environment (JRE) | [Not in a server](#outside) | A program from a page leaves its sandbox on the client. No server takes part. |

<a id="answer-unknown"></a>

### Not known

| Vulnerability | Product | Card | Why |
|---|---|---|---|
| CVE-2026-155117 | Mitel MiCollab | [Text runs as code in the JVM](#code) | The attacker is on the machine already and supplies a configuration file. Whether Java code reads it is not public. |
| CVE-2026-115731 | Puppet Enterprise | [Objects are built from data](#objects) | The server runs Ruby code in the JVM. Whether a program that this code starts passes the place where the agent looks was not tried. |
| CVE-2026-83549 | SonicWall SMA1000 Appliances | [A program is started](#program) | The mistake is in a shell script that gets the value as an argument. The agent sees only the argument. |
| CVE-2026-66384 | JFrog Artifactory | [A file is written, uploaded or deleted](#write) | The vendor does not say where the path comes from. If another registry sends it, the agent only records a name that climbs out. |
| CVE-2026-22719 | Broadcom VMware Aria Operations | [A program is started](#program) | The vendor does not say which program puts the command together. |
| CVE-2026-20128 | Cisco Catalyst SD-WAN Manager | [A secret lies open](#secret) | A password lies in a file that a request can read. The vendor does not say how the request names it. |
| CVE-2026-20045 | Cisco Unified Communications Manager | [Text runs as code in the JVM](#code) | The vendor says only that input in a request is not checked. |
| CVE-2026-15410 | SonicWall SMA1000 Appliances | [Text runs as code in the JVM](#code) | The vendor says only that an administrator can run commands by way of code. |
| CVE-2026-10520 | Ivanti Sentry | [A program is started](#program) | The vendor does not say which program puts the command together. |
| CVE-2026-6973 | Ivanti Endpoint Manager Mobile (EPMM) | [Text runs as code in the JVM](#code) | The vendor says only that an administrator can run code. |
| CVE-2025-20337 | Cisco Identity Services Engine | [A program is started](#program) | As far as known the value reaches a shell script as an argument, and the script makes a command of it. The agent sees only an argument. |
| CVE-2025-20281 | Cisco Identity Services Engine | [A program is started](#program) | As far as known the value reaches a shell script as an argument, and the script makes a command of it. The agent sees only an argument. |
| CVE-2024-21287 | Oracle Agile Product Lifecycle Management (PLM) | [A file is read](#read) | The vendor says only that files can be read without a login. |
| CVE-2023-34192 | Synacor Zimbra Collaboration Suite (ZCS) | [Text from a request runs as a script in somebody's browser](#script) | Whether the script comes back in the answer to the same request or is kept with the draft is not public. |
| CVE-2022-24682 | Synacor Zimbra Collaborate Suite (ZCS) | [Text from a request runs as a script in somebody's browser](#script) | A link brings markup inside a value of the calendar, and it is decoded again. Whether the server does that or a script of the page is not public. |
| CVE-2021-1497 | Cisco HyperFlex HX | [A program is started](#program) | As far as known another program than the Java server puts this command together. |
| CVE-2020-12271 | Sophos SFOS | [A query asks for something else](#query) | As far as known the Java part passes the values on to a script in Perl, and that puts the query together. |
| CVE-2013-3993 | IBM InfoSphere BigInsights | [A file is read](#read) | The vendor says only that a parameter names the file. |
| CVE-2013-0629 | Adobe ColdFusion | [A file is read](#read) | The vendor says only that restricted directories can be reached. |
| CVE-2012-3152 | Oracle Fusion Middleware | [A file is read](#read) | The Reports server gets the address of a file. Whether Java code opens it there is not public. |

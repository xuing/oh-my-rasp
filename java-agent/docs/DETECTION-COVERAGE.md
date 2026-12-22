# OhMyRASP Detection Coverage

> **Generated** by `scripts/gen-detection-coverage.py` — derived from the agent
> sources and acceptance suite, not written by hand. Re-run after changing hooks,
> detectors, or acceptance scripts. `--check` fails CI when this file is stale.

## Summary

| Metric | Count |
|--------|------:|
| Hook families (instrumentation points) | 37 |
| Detector capabilities (public `detect*` entry points) | 64 |
| Algorithm signatures asserted in acceptance scripts | 208 |
| End-to-end vulnerability acceptance scenarios | 139 |
| JDK lines exercised | 6 |
| Primary rule ids defined, not wired (in none of the counts above) | 0 |

## Hook families

Instrumentation points registered by `HookRegistry.defaults()`. Each module
rewrites a family of risky call sites and routes them to a detector class.

| Family | Hook module |
|--------|-------------|
| Archive | `ArchiveHookModule` |
| ArgumentParser | `ArgumentParserHookModule` |
| Base64 | `Base64HookModule` |
| ClassLoader | `ClassLoaderHookModule` |
| ContainerDeployment | `ContainerDeploymentHookModule` |
| ElasticLz4 | `ElasticLz4HookModule` |
| Expression | `ExpressionHookModule` |
| File | `FileHookModule` |
| Hessian | `HessianHookModule` |
| HttpInvoker | `HttpInvokerHookModule` |
| Include | `IncludeHookModule` |
| JavaBeans | `JavaBeansHookModule` |
| JavaCompilation | `JavaCompilationHookModule` |
| Jmx | `JmxHookModule` |
| Jndi | `JndiHookModule` |
| Jwt | `JwtHookModule` |
| MultipartUpload | `MultipartUploadHookModule` |
| NativeLibrary | `NativeLibraryHookModule` |
| Network | `NetworkHookModule` |
| ObjectInputStream | `ObjectInputStreamHookModule` |
| OpenWire | `OpenWireHookModule` |
| PolymorphicDeserialization | `PolymorphicDeserializationHookModule` |
| Process | `ProcessHookModule` |
| RequestBody | `RequestBodyHookModule` |
| Response | `ResponseHookModule` |
| RmiRegistry | `RmiRegistryHookModule` |
| Servlet | `ServletHookModule` |
| ServletParameter | `ServletParameterHookModule` |
| Session | `SessionHookModule` |
| SparkSubmit | `SparkSubmitHookModule` |
| SpringConfig | `SpringConfigHookModule` |
| Sql | `SqlHookModule` |
| WebFlux | `WebFluxHookModule` |
| XmlAttachment | `XmlAttachmentHookModule` |
| XmlRpc | `XmlRpcHookModule` |
| Xxe | `XxeHookModule` |
| YarnSubmit | `YarnSubmitHookModule` |

## Detector capabilities

The detector classes in `agents/java21/src/main/java/io/ohmyrasp/agent/detect/` expose **64**
distinct public `detect*` entry points. Hooks call the class that owns each one;
`DetectorEngine.detectRequest` runs the request-level detectors in a fixed first-match order.

| Class | Entry points |
|-------|--------------|
| `Base64DecodeDetector` | `detectBase64Decode` |
| `CodeExecutionDetector` | `detectEval` · `detectExpression` · `detectJavaCompilation` · `detectLoadLibrary` · `detectOgnl` · `detectWebshellCallable` · `detectWebshellCallableDispatch` · `detectWebshellEval` · `detectWebshellEvalFromHook` |
| `CredentialDetector` | `detectJwtVerificationFailure` |
| `DeserializationDetector` | `detectDeserialization` · `detectFastjsonClassResource` · `detectHessianAllocation` · `detectHttpInvokerDeserialization` · `detectHttpObjectStreamDeserialization` · `detectOpenWireThrowable` · `detectPolymorphicType` · `detectRmiRegistryBind` · `detectSessionDeserialization` · `detectXmlDecoderExpression` · `detectXmlDecoderOperation` · `detectXmlRpcSerializableValue` |
| `DetectorEngine` | `detectRequest` · `detectRequestEntryChain` · `detectScannerUserAgent` |
| `FileAccessDetector` | `detectArgumentFileExpansion` · `detectDirectoryList` · `detectFileRead` · `detectInclude` · `detectServletIncludeAttributes` |
| `FileUploadDetector` | `detectFileUpload` · `detectWebdavUpload` |
| `HostFileMutationDetector` | `detectArchiveExtraction` · `detectFileDelete` · `detectFileWrite` · `detectGeneratedScriptFileWrite` · `detectJmxFileWrite` · `detectLink` · `detectRename` · `detectWebshellFileWrite` · `detectWebshellFileWriteFromHook` · `detectWindowsStreamWrite` |
| `JdbcDetector` | `detectJdbcUrl` · `detectSql` · `detectSqlException` · `detectSqlExceptionFromHook` · `detectSqlRegex` |
| `NetworkDestinationDetector` | `detectDns` · `detectUrl` · `detectXmlAttachmentReference` · `detectXxeEntity` |
| `ProcessDetector` | `detectCommand` · `detectWebshellCommand` · `detectWebshellCommandFromHook` · `detectWebshellLdPreload` |
| `RemoteJobDetector` | `detectRemoteJob` |
| `RemoteResourceDetector` | `detectClassLoaderUrl` · `detectJmxMBeanInvoke` · `detectJndi` · `detectSpringConfigLocation` |
| `ResponseContentDetector` | `detectMarkupParameter` · `detectResponseDataLeak` · `detectXssEcho` |

Not counted: **3** compatibility stubs whose every overload only returns an
empty result, so they decide nothing (the rule each is named for is decided by another entry point): `DeserializationDetector` `detectHessianType` · `detectProtocolClassInstantiation`, `RemoteResourceDetector` `detectJaasConfig`.

## Rule scope

The index covers literal detection IDs in the primary engine and hooks, reviewed computed IDs, and named findings in the Java backports. A row with both columns populated has distinct branches or a product-specific exclusion. General request indicators still need runtime evidence to establish an effect.

The descriptions live in the [general catalog](../rules/general.json) and [product-specific catalog](../rules/product.json). Scope describes applicability. Policy selection continues to use the exact event ID.

### Primary agent

| Algorithm identifier | Cross-product evidence | Product or component dependency |
|---|---|---|
| `archive_traversal` | While the application unpacks an archive, an entry's name, such as ../../app.jsp, places the file outside the folder it is unpacked into. | — |
| `base64_avx512_tail_underflow` | — | Base64 input has the length and padding that make the JDK's fast decoder for AVX-512 processors write outside its buffer (CVE-2026-114938). |
| `classloader_remote` | The JVM is about to define a class whose bytes came from a remote URL, or RMI chose to load classes from a remote codebase. | — |
| `command_common` | The application starts a command that attacks commonly use: reading /etc/passwd, opening a reverse shell, or piping a download into a shell. | — |
| `command_config_injection` | — | RocketMQ's filter server manager starts a shell command with extra shell operators, which happens when its configured home path was changed to hold a command (CVE-2023-33246). |
| `command_config_listener` | — | Apache Solr's RunExecutableListener, which can be set up through the Solr configuration API, starts a program. |
| `command_dnslog` | The application starts a network tool such as curl or ping with a destination on a domain that testers and attackers use to confirm that their code ran. | — |
| `command_error` | The application starts a shell command with an unclosed quote, a common sign of a failed injection attempt. | — |
| `command_reflect` | The application starts a command through Java reflection instead of a direct call. Checked only when the policy has a rule for it. | — |
| `command_semantic_decision` | The optional decision model judged a suspicious command, from its arguments and the request, to be an attack. | — |
| `command_spring_remote_init` | — | A Spring configuration file fetched over HTTP declares a bean that starts a command, and Spring is about to run it. |
| `command_userinput` | Text from the request supplies shell syntax, such as ; or a pipe, in the command the application runs. A value passed as a plain argument does not count. | — |
| `deleteFile_userinput` | The request names a file to delete that lies outside the folder the application deletes from. An exact path from the request counts only when the policy has a rule for it. | — |
| `deserialization_blacklist` | — | Java deserialization is about to load a class on the list of classes that attacks use to run code. |
| `deserialization_cluster_message` | — | A message between cluster nodes (Tomcat, JGroups or Hazelcast) holds a class that attacks use to run code when it is deserialized. |
| `deserialization_fastjson_resource_url` | — | JSON input names a type that makes Fastjson look for a class at a URL, the first step in loading an attacker's class. |
| `deserialization_gadget` | — | Java deserialization is about to load a class from a library whose classes attacks chain together to run code, such as Commons Collections or Commons BeanUtils. |
| `deserialization_hessian_type` | — | Hessian data names a class that attacks use to run code, and the decoder is about to create an object of it. |
| `deserialization_http_invoker` | — | A request reaches Spring HTTP Invoker, which deserializes Java objects straight from the request body. Checked only when the policy has a rule for it. |
| `deserialization_http_object_stream` | The application deserializes Java objects straight from the body of an HTTP request. Checked only when the policy has a rule for it. | — |
| `deserialization_jms_object_message` | A JMS object message holds a class that attacks use to run code when it is deserialized. | — |
| `deserialization_logging_message` | — | A log event received over the network by Log4j's socket server holds a class that attacks use to run code when it is deserialized. |
| `deserialization_polymorphic_type` | — | JSON, XML or YAML input tells the parser to create an object of a class that attacks use to run code. |
| `deserialization_protocol_class` | — | An OpenWire message to ActiveMQ names a class to create as an exception that is not an exception, the way attacks on ActiveMQ run code. |
| `deserialization_remoting_transport` | — | Data received through one of WebLogic's own remote call protocols, T3 or IIOP, holds a class that attacks use to run code when it is deserialized. |
| `deserialization_rmi_registry_bind` | A remote client registers a proxy or a reference in the application's RMI registry. Checked only when the policy has a rule for it. | — |
| `deserialization_rmi_transport` | Data received through Java RMI holds a class that attacks use to run code when it is deserialized. | — |
| `deserialization_semantic_decision` | The optional decision model judged a suspicious deserialization, from the class and the request, to be an attack. | — |
| `deserialization_session_file` | — | The session ID looks like a file path, for example with a slash or a leading dot. Where sessions are kept in files, it makes the server deserialize a file the attacker placed. |
| `deserialization_signed_object` | — | A remote call, such as one to the Jenkins command line, holds a SignedObject, which attacks use to hide another object from deserialization filters. |
| `deserialization_webflow_state` | — | The page state that Spring Web Flow reads back from the browser holds a class that attacks use to run code when it is deserialized. |
| `deserialization_xmlrpc_serialized` | — | Apache XML-RPC deserializes a Java object sent inside an XML-RPC value. Checked only when the policy has a rule for it. |
| `directory_reflect` | The application lists a directory through Java reflection instead of a direct call. Checked only when the policy has a rule for it. | — |
| `directory_unwanted` | The application lists a protected system directory, whoever chose it. Checked only when the policy has a rule for it. | — |
| `directory_userinput` | The request chooses the directory the application lists, and it is a protected system directory. Any other directory counts only when the policy has a rule for it. | — |
| `dns_blacklist` | The application looks up a name on a domain that testers and attackers use to confirm that their code ran. | — |
| `el_runtime` | An expression in Java's Expression Language (EL) uses calls that run code or commands, or a command is started while one is evaluated. | — |
| `eval_regex` | Code the application evaluates matches a regular expression from the policy, or the built-in one for code hidden by encoding. Checked only when the policy has a rule for it. | — |
| `expression_runtime` | An expression in an engine without a rule of its own uses calls that run code or commands, or a command is started while one is evaluated. | — |
| `expression_semantic_decision` | The optional decision model judged a suspicious expression or script, from its text and the request, to be an attack. | — |
| `fileUpload_java_archive` | A request uploads a Java archive (JAR, WAR or similar) that the application's own deployment policy refuses. An upload that only looks like a deployment counts when the policy has a rule for it. | — |
| `fileUpload_multipart_exe` | An uploaded file has the name of a Windows program or script, such as .exe, .dll or .bat. | — |
| `fileUpload_multipart_expression` | The name of an uploaded file holds an expression that would run code if the application evaluated it. | — |
| `fileUpload_multipart_html` | An uploaded file has the name of a web page or script, such as .html or .js, which can attack visitors if the site serves it. | — |
| `fileUpload_multipart_script` | An uploaded file has the name of a server script, such as .jsp or .php, or of a web server configuration file such as .htaccess. | — |
| `fileUpload_path_traversal` | The name of an uploaded file holds a path, such as ../, that leads outside the upload folder. | — |
| `fileUpload_semantic_decision` | The optional decision model judged a suspicious file upload, from the file name and the request, to be an attack. | — |
| `fileUpload_webdav` | A WebDAV copy or move gives a file the name of a server script, such as .jsp, or puts it in an unsafe place outside the site. | — |
| `include_protocol` | The application includes a file through a protocol such as http, file or jar instead of a local path. | — |
| `include_userinput` | The request chooses the file the application includes, and its path leaves the expected folder. Any other path counts only when the policy has a rule for it. | — |
| `java_compile_runtime` | Java source that the application compiles while running holds calls that start commands or evaluate scripts. | — |
| `javascript_runtime` | JavaScript evaluated inside the application uses calls that run Java code or commands, or a command is started while it runs. | — |
| `jdbc_derby_code_loading` | — | A connection URL for the Derby database turns on options that load Java code. |
| `jdbc_h2_init` | — | A connection URL for the H2 database uses its INIT option to run a script or Java code when it connects. |
| `jdbc_mysql_deserialization` | — | A MySQL connection URL turns on options that make the driver deserialize Java objects sent by the server, which a hostile server uses to run code. |
| `jexl_runtime` | An expression in Apache Commons JEXL uses calls that run code or commands, or a command is started while one is evaluated. | — |
| `jiffle_runtime` | A script in Jiffle, the image processing language that GeoServer uses, holds Java calls that run code or commands. | — |
| `jmx_file_write` | A management (JMX) operation writes a file to a path given to it, and the file is a server script such as .jsp. | — |
| `jmx_remote_config` | A management (JMX) operation is given a remote address to load its configuration from, a known way to run code in ActiveMQ. | ActiveMQ broker settings given as an XBean or Spring location count too. |
| `jndi_disable_all` | The application looks up a remote address through JNDI, such as an ldap:// or rmi:// URL, which can load an attacker's code. This is how Log4Shell works. | — |
| `jndi_jaas_config` | The JDK's JNDI login module, set up through a login configuration, looks up a remote address such as an ldap:// URL. | — |
| `jndi_semantic_decision` | The optional decision model judged a suspicious JNDI lookup, from the name and the request, to be an attack. | — |
| `link_webshell` | A link gives a harmless-looking file, such as an image, the name of a server script such as .jsp. | — |
| `loadLibrary_unc` | On Windows, the application loads a native library from a network share (a path that starts with two backslashes). | — |
| `ognl_blacklist` | — | An OGNL expression names a class or a setting that attacks use to run code or to turn off OGNL's own protection. |
| `ognl_length_limit` | — | An OGNL expression is longer than 400 characters. Applications rarely need that, and attacks often do. |
| `ognl_runtime` | An OGNL expression uses calls that run code or commands, or a command is started while one is evaluated. | — |
| `readFile_argument_expansion` | — | A command line parser in the application replaces an argument that starts with @ with the contents of a protected file, as in the Jenkins flaw CVE-2024-23897. |
| `readFile_outsideWebroot` | The application reads a file in a system directory, whoever chose it. Checked only when the policy has a rule for it. | — |
| `readFile_semantic_decision` | The optional decision model judged a suspicious file read, from the path and the request, to be an attack. | — |
| `readFile_unwanted` | The application reads a sensitive file, such as a password file or a private key, whoever chose it. | — |
| `readFile_userinput` | The request chooses the file the application reads, and it is a protected one. Any other file counts only when the policy has a rule for it. | — |
| `readFile_userinput_http` | The request gives an http or https address to code that reads files, so the application fetches a page an attacker chose. | — |
| `readFile_userinput_unwanted` | The request gives a file: or php: address to code that reads files, a way around checks made on ordinary paths. | — |
| `rename_webshell` | A rename gives a harmless-looking file, such as an image, the name of a server script such as .jsp. | — |
| `request_debug_process_launch` | A request to a debug page names a program to start. The rule reads the request only and does not confirm that a program started. | — |
| `request_default_credential` | — | A request to a login or administration page uses a well-known default user name and password. |
| `request_default_crypto_cookie` | — | A rememberMe cookie, decrypted with a well-known default key of Apache Shiro, holds a serialized Java object. |
| `request_default_jwt_secret` | — | The request's bearer token (JWT) is signed with a well-known default secret, so anyone could have made it. |
| `request_dynamic_script_config` | — | A request changes the application's configuration to hold a script that runs code or commands. |
| `request_empty_credential_bypass` | — | A request to an administration page sends an empty user name and password together with a parameter known to skip the login. |
| `request_expression_header` | A request header holds an expression that would run code if the application evaluated it. | — |
| `request_expression_parameter` | A parameter or body field holds an expression that would run code if the application evaluated it. | — |
| `request_expression_parameter_name` | The name of a request parameter holds an expression that would run code if the application evaluated it. | — |
| `request_expression_path` | The request path holds an expression that would run code if the application evaluated it. | — |
| `request_forged_include_attribute` | A request from a client carries the attributes that Java web servers set for their own internal includes, and they point to a protected file. This is how the Ghostcat flaw works. | An include made by the Liferay portal itself does not count. |
| `request_internal_forward` | A request parameter asks the application to forward to an administration or other internal page. | — |
| `request_internal_identity` | — | A request to a sensitive path presents the user agent that Nacos servers use among themselves, a known way around Nacos's login. |
| `request_internal_resource` | The request path, once decoded, leads to a file the web server must not serve, such as one under WEB-INF. | — |
| `request_java_bean_pollution` | The name of a request parameter leads to the application's class loader, as in the Spring4Shell attack. | — |
| `request_jndi_lookup` | A parameter or header holds a JNDI lookup of a remote address, such as the ${jndi:ldap://...} text of Log4Shell. | — |
| `request_json_patch_expression` | The path in a JSON Patch request holds an expression that would run code if the application evaluated it. | — |
| `request_jwt_verification_failure` | — | In DataEase, a request goes on to the application although the check of its login token (JWT) failed. |
| `request_message_selector_expression` | The filter of a message subscription (a STOMP selector) holds an expression that would run code if the application evaluated it. | — |
| `request_ogc_filter_sql_injection` | A filter sent to a map service, such as GeoServer, holds SQL syntax that could change the database query. | — |
| `request_path_confusion` | The request path is written so that two parts of the application can read it differently, for example with encoded slashes or dots, which can get around access checks. | — |
| `request_plot_command_injection` | A parameter of a plotting page, such as the one OpenTSDB passes to Gnuplot, holds an instruction that runs a command. | — |
| `request_remote_content_stream` | — | A request gives Apache Solr a file or remote address to read its content from, or turns that feature on. |
| `request_remote_import_script_write` | — | A request asks the application to import a file from a remote address and save it under the name of a server script. |
| `request_remote_job_submission` | — | A request submits a job that runs a shell command, or Spark or YARN accepts one from a user without the role to submit. A job that only names a remote program, and a command sent to YARN, count when the policy has a rule for them. |
| `request_repository_webroot_write` | — | A request sets a storage location, such as an Elasticsearch snapshot repository, to a folder that the web server runs scripts from. |
| `request_scanner` | The request's user agent names a known scanner, such as sqlmap or Nikto. Checked only when the policy has a rule for it. | — |
| `request_scheduler_shell_job` | — | A request gives a job scheduler, such as XXL-JOB, a job of a shell type together with the script to run. |
| `request_semantic_decision` | The optional decision model judged a suspicious request, from its path, parameters and headers, to be an attack. | — |
| `request_serialized_client_state` | The page state that a request sends back, such as the JSF view state, holds a serialized Java object. | — |
| `request_server_side_script_put` | An HTTP PUT request asks to store a file with the name of a server script, such as .jsp. | — |
| `request_setup_state_reset` | — | A request parameter tries to mark the application as not set up yet, which would let anyone run its setup again. Confluence had this flaw. |
| `request_sql_identifier_injection` | A request parameter that names a column, field or table holds SQL syntax. The rule reads the request only. Checked only when the policy has a rule for it. | — |
| `request_sql_sort_injection` | A request parameter that sets the sort order holds SQL syntax. The rule reads the request only. Checked only when the policy has a rule for it. | — |
| `request_template_loader_enable` | — | A request changes the settings of a template engine so that templates can be loaded from request parameters, the first step of a known attack on Apache Solr. |
| `request_template_parameter` | A parameter or body field holds template code that would run code if the application rendered it. | — |
| `request_template_source` | A request to a template or preview page names a template at a remote address or an unsafe path. | — |
| `request_typed_parameter_deserialization` | — | The name of a request parameter states a Java class for its value, and it is a class that attacks use to run code. |
| `request_typed_payload_deserialization` | — | The request body states a Java class to create, and it is a class that attacks use to run code. |
| `request_upload_filename_override` | — | A request parameter replaces the name of an uploaded file with an unsafe path, as in the Struts flaw CVE-2023-50164. |
| `request_xml_polymorphic_gadget` | — | The XML in the request body names a Java class that attacks use to run code when the XML is turned into objects. |
| `request_xxe_payload` | A request parameter holds XML that asks the parser to load a file or a remote address. The rule reads the request only and does not confirm that the XML was parsed. | — |
| `response_dataLeak` | A response holds what looks like a Chinese identity card number, a mobile phone number or a bank card number. Checked only when the policy has a rule for it. | — |
| `script_runtime` | A Groovy, MVEL or other script evaluated inside the application uses calls that run code or commands, or a command is started while it runs. | — |
| `spel_runtime` | An expression in the Spring Expression Language (SpEL) uses calls that run code or commands, or a command is started while one is evaluated. | — |
| `spring_remote_config` | — | Spring loads a configuration file from a remote address. Such a file can create any object and run code. |
| `sql_derby_code_execution` | — | SQL sent to the Derby database installs a Java archive, changes where the database loads classes from, or defines a routine written in Java. |
| `sql_exception` | The database rejected a query with an error that injection attempts often cause, such as a syntax error. Checked only when the policy has a rule for it. | — |
| `sql_h2_code_execution` | — | SQL sent to the H2 database runs a script or defines a function that holds Java code. |
| `sql_identifier_injection` | Text that the application puts into a query as a column or table name, or through a raw MyBatis ${} placeholder, holds SQL syntax. | In MyBatis, the SQL syntax must come from a raw ${} placeholder. |
| `sql_policy` | The query itself looks injected, whatever the request held: a text that never closes, a condition that is always true, or functions that attacks use. | — |
| `sql_regex` | A SQL query matches a regular expression from the policy. Checked only when the policy has a rule for it. | — |
| `sql_semantic_decision` | The optional decision model judged a suspicious SQL query, from its text and the request, to be an attack. | — |
| `sql_userinput` | Text from the request became part of the structure of a SQL query, instead of staying a value in it. | — |
| `ssrf_aws` | — | The application connects to the address where cloud providers serve a machine's metadata, which can hold access keys. |
| `ssrf_common` | The application connects to a domain that testers and attackers use to confirm that their code ran. | — |
| `ssrf_obfuscate` | The application connects to a host written in an unusual way, such as an IP address as one number, or to a malformed URL. Attacks do this to get past address checks. | — |
| `ssrf_protocol` | The application opens a URL with a protocol that attacks use to reach files or internal services, such as gopher, dict or jar. | — |
| `ssrf_semantic_decision` | The optional decision model judged a suspicious outgoing connection, from its destination and the request, to be an attack. | — |
| `ssrf_userinput` | The request chooses the address the application connects to, and it is an internal one. An outside address counts only when the policy has a rule for it. | — |
| `template_runtime` | A template evaluated inside the application uses calls that run code or commands, or a command is started while one is rendered. | — |
| `webshell_callable` | The request names a function that runs commands, such as exec, and a JSP page calls it through reflection. A call from other code counts only when the policy has a rule for it. | — |
| `webshell_command` | A JSP page runs a command taken from the request, which is what a web shell does. Other code that does so counts only when the policy has a rule for it. | — |
| `webshell_eval` | A JSP page evaluates code taken from the request, which is what a web shell does. Other code that does so counts only when the policy has a rule for it. | — |
| `webshell_file_put_contents` | The application writes code from the request into a file with the name of a server script, such as .jsp. | — |
| `webshell_ld_preload` | The application starts a command with an environment variable, such as LD_PRELOAD, that loads a chosen library into the new program. | — |
| `writeFile_NTFS` | On Windows, the application writes to a named stream of a file, such as page.jsp:data, which can hide content or get past checks of file names. Checked only when the policy has a rule for it. | — |
| `writeFile_config_path` | — | RocketMQ saves its configuration to an unsafe path, such as one under /tmp, which happens when a request changed where the configuration is kept. |
| `writeFile_generated_script` | The application writes a script file that runs commands, and its content or path comes from the request. | — |
| `writeFile_reflect` | The application writes a JSP file through Java reflection instead of a direct call. | — |
| `writeFile_script` | The application writes a file with the name of a server script, such as .jsp, which the web server could then run. | — |
| `writeFile_semantic_decision` | The optional decision model judged a suspicious file write, from the path and the request, to be an attack. | — |
| `xml_decoder_runtime` | XML read by Java's XMLDecoder, which can call any method, starts a command. | — |
| `xml_decoder_webshell` | XML read by Java's XMLDecoder, which can call any method, opens a server script such as .jsp for writing. | — |
| `xpath_runtime` | An XPath expression uses calls that run Java code or commands, or a command is started while one is evaluated. | — |
| `xss_echo` | An HTML response repeats script or markup from the request unchanged, so it could run in the visitor's browser. Checked only when the policy has a rule for it. | — |
| `xss_userinput` | A request parameter holds script or markup that could run in a visitor's browser. The rule reads the request only. Checked only when the policy has a rule for it. | — |
| `xxe_file` | An XML parser opens a sensitive file, such as /etc/passwd, because the document asked for it. | — |
| `xxe_protocol` | An XML document makes the parser load something from another place, such as a web address or a network share. | — |
| `xxe_semantic_decision` | The optional decision model judged a suspicious external reference in an XML document, from its address and the request, to be an attack. | — |

### Backport agents

| Algorithm identifier | Cross-product evidence | Product or component dependency |
|---|---|---|
| `java8_archive_entry_traversal_write`, `java11_archive_entry_traversal_write`, `java17_archive_entry_traversal_write` | While the application unpacks an archive, an entry's name, such as ../../app.jsp, places the file outside the folder it is unpacked into. | — |
| `java8_base64_avx512_tail_underflow`, `java11_base64_avx512_tail_underflow`, `java17_base64_avx512_tail_underflow` | — | Base64 input has the length and padding that make the JDK's fast decoder for AVX-512 processors write outside its buffer (CVE-2026-114938). |
| `java8_classloader_remote_codebase`, `java11_classloader_remote_codebase`, `java17_classloader_remote_codebase` | The JVM is about to define a class whose bytes came from a remote URL, or RMI chose to load classes from a remote codebase. | — |
| `java8_command_dnslog`, `java11_command_dnslog`, `java17_command_dnslog` | The application starts a network tool such as curl or ping with a destination on a domain that testers and attackers use to confirm that their code ran. | — |
| `java8_command_error`, `java11_command_error`, `java17_command_error` | The application starts a shell command with an unclosed quote, a common sign of a failed injection attempt. | — |
| `java8_command_execution_exploit_primitive`, `java11_command_execution_exploit_primitive`, `java17_command_execution_exploit_primitive` | The application starts a command from inside an expression, a script, a database routine or an object being deserialized, or a command that attacks commonly use. Reported by the agents for Java 8, 11 and 17. | A program started by Apache Solr's RunExecutableListener, or by a bean in a Spring file fetched over HTTP, counts too. |
| `java8_command_execution_shell_meta`, `java11_command_execution_shell_meta`, `java17_command_execution_shell_meta` | Text from the request supplies shell syntax, such as ; or a pipe, in the command the application runs. | RocketMQ's filter server manager starts a shell command with extra shell operators (CVE-2023-33246), or a job scheduler starts a script file. |
| `command_semantic_decision` | The optional decision model judged a suspicious command, from its arguments and the request, to be an attack. | — |
| `deleteFile_userinput` | The request names a file to delete that lies outside the folder the application deletes from. | — |
| `java8_deserialization_fastjson_resource_url`, `java11_deserialization_fastjson_resource_url`, `java17_deserialization_fastjson_resource_url` | — | JSON input names a type that makes Fastjson look for a class at a URL, the first step in loading an attacker's class. |
| `java8_deserialization_gadget_class`, `java11_deserialization_gadget_class`, `java17_deserialization_gadget_class` | — | Java deserialization is about to load a class that attacks use to run code, or a proxy for a listed interface. Reported by the agents for Java 8, 11 and 17. |
| `java8_deserialization_hessian_type`, `java11_deserialization_hessian_type`, `java17_deserialization_hessian_type` | — | Hessian data names a class that attacks use to run code, and the decoder is about to create an object of it. |
| `java8_deserialization_protocol_class`, `java11_deserialization_protocol_class`, `java17_deserialization_protocol_class` | — | An OpenWire message to ActiveMQ names a class to create as an exception that is not an exception, the way attacks on ActiveMQ run code. |
| `deserialization_semantic_decision` | The optional decision model judged a suspicious deserialization, from the class and the request, to be an attack. | — |
| `java8_directory_userinput`, `java11_directory_userinput`, `java17_directory_userinput` | The request chooses the directory the application lists, and it is a protected system directory. | — |
| `java8_el_runtime_execution`, `java11_el_runtime_execution`, `java17_el_runtime_execution` | An expression in Java's Expression Language (EL) uses calls that run code or commands, or a command is started while one is evaluated. | — |
| `expression_semantic_decision` | The optional decision model judged a suspicious expression or script, from its text and the request, to be an attack. | — |
| `fileUpload_java_archive` | A request uploads a Java archive (JAR, WAR or similar) that the application's own deployment policy refuses. | — |
| `fileUpload_multipart_exe` | An uploaded file has the name of a Windows program or script, such as .exe, .dll or .bat. | — |
| `fileUpload_multipart_expression` | The name of an uploaded file holds an expression that would run code if the application evaluated it. | — |
| `fileUpload_multipart_html` | An uploaded file has the name of a web page or script, such as .html or .js, which can attack visitors if the site serves it. | — |
| `fileUpload_multipart_script` | An uploaded file has the name of a server script, such as .jsp or .php, or of a web server configuration file such as .htaccess. | — |
| `fileUpload_path_traversal` | The name of an uploaded file holds a path, such as ../, that leads outside the upload folder. | — |
| `fileUpload_semantic_decision` | The optional decision model judged a suspicious file upload, from the file name and the request, to be an attack. | — |
| `java8_file_generated_plot_script_command`, `java11_file_generated_plot_script_command`, `java17_file_generated_plot_script_command` | The application writes a script file that runs commands, and its content or path comes from the request. | — |
| `java8_file_script_write`, `java11_file_script_write`, `java17_file_script_write` | The application writes a file with the name of a server script, such as .jsp, which the web server could then run. | A script that Maven saves in its repository, or that TeamCity unpacks with a plugin at startup, does not count. |
| `java8_file_sensitive_read`, `java11_file_sensitive_read`, `java17_file_sensitive_read` | The application opens a protected system or credential file, or a file that an XML attachment or a path in the request led to. Reported by the agents for Java 8, 11 and 17. | — |
| `java8_jaas_jndi_remote_provider`, `java11_jaas_jndi_remote_provider`, `java17_jaas_jndi_remote_provider` | The JDK's JNDI login module, set up through a login configuration, looks up a remote address such as an ldap:// URL. | — |
| `java8_java_compile_runtime_execution`, `java11_java_compile_runtime_execution`, `java17_java_compile_runtime_execution` | Java source that the application compiles while running holds calls that start commands or evaluate scripts. | — |
| `java8_jdbc_derby_code_loading`, `java11_jdbc_derby_code_loading`, `java17_jdbc_derby_code_loading` | — | A connection URL for the Derby database turns on options that load Java code. |
| `java8_jdbc_h2_code_execution`, `java11_jdbc_h2_code_execution`, `java17_jdbc_h2_code_execution` | — | A connection URL for the H2 database uses its INIT option to run a script or Java code when it connects. |
| `java8_jdbc_mysql_deserialization`, `java11_jdbc_mysql_deserialization`, `java17_jdbc_mysql_deserialization` | — | A MySQL connection URL turns on options that make the driver deserialize Java objects sent by the server, which a hostile server uses to run code. |
| `java8_jexl_runtime_execution`, `java11_jexl_runtime_execution`, `java17_jexl_runtime_execution` | An expression in Apache Commons JEXL uses calls that run code or commands, or a command is started while one is evaluated. | — |
| `java8_jmx_remote_config_source`, `java11_jmx_remote_config_source`, `java17_jmx_remote_config_source` | A management (JMX) operation is given a remote address to load its configuration from, a known way to run code in ActiveMQ. | ActiveMQ broker settings given as an XBean or Spring location count too. |
| `java8_jmx_script_file_write`, `java11_jmx_script_file_write`, `java17_jmx_script_file_write` | A management (JMX) operation writes a file to a path given to it, and the file is a server script such as .jsp. | — |
| `java8_jndi_remote_lookup`, `java11_jndi_remote_lookup`, `java17_jndi_remote_lookup` | The application looks up a remote address through JNDI, such as an ldap:// or rmi:// URL, which can load an attacker's code. This is how Log4Shell works. | — |
| `jndi_semantic_decision` | The optional decision model judged a suspicious JNDI lookup, from the name and the request, to be an attack. | — |
| `readFile_semantic_decision` | The optional decision model judged a suspicious file read, from the path and the request, to be an attack. | — |
| `java8_request_debug_process_launch`, `java11_request_debug_process_launch`, `java17_request_debug_process_launch` | A request to a debug page names a program to start. The rule reads the request only and does not confirm that a program started. | — |
| `java8_request_default_credential`, `java11_request_default_credential`, `java17_request_default_credential` | — | A request to a login or administration page uses a well-known default user name and password. |
| `java8_request_default_crypto_cookie`, `java11_request_default_crypto_cookie`, `java17_request_default_crypto_cookie` | — | A rememberMe cookie, decrypted with a well-known default key of Apache Shiro, holds a serialized Java object. |
| `java8_request_default_jwt_secret`, `java11_request_default_jwt_secret`, `java17_request_default_jwt_secret` | — | The request's bearer token (JWT) is signed with a well-known default secret, so anyone could have made it. |
| `java8_request_dynamic_script_config`, `java11_request_dynamic_script_config`, `java17_request_dynamic_script_config` | — | A request changes the application's configuration to hold a script that runs code or commands. |
| `java8_request_empty_credential_bypass`, `java11_request_empty_credential_bypass`, `java17_request_empty_credential_bypass` | — | A request to an administration page sends an empty user name and password together with a parameter known to skip the login. |
| `java8_request_expression_header`, `java11_request_expression_header`, `java17_request_expression_header` | A request header holds an expression that would run code if the application evaluated it. | — |
| `java8_request_expression_parameter`, `java11_request_expression_parameter`, `java17_request_expression_parameter` | A parameter or body field holds an expression that would run code if the application evaluated it. | — |
| `java8_request_expression_parameter_name`, `java11_request_expression_parameter_name`, `java17_request_expression_parameter_name` | The name of a request parameter holds an expression that would run code if the application evaluated it. | — |
| `java8_request_expression_path`, `java11_request_expression_path`, `java17_request_expression_path` | The request path holds an expression that would run code if the application evaluated it. | — |
| `java8_request_forged_include_attribute`, `java11_request_forged_include_attribute`, `java17_request_forged_include_attribute` | A request from a client carries the attributes that Java web servers set for their own internal includes, and they point to a protected file. This is how the Ghostcat flaw works. | An include made by the Liferay portal itself does not count. |
| `java8_request_internal_forward`, `java11_request_internal_forward`, `java17_request_internal_forward` | A request parameter asks the application to forward to an administration or other internal page. | — |
| `java8_request_internal_identity`, `java11_request_internal_identity`, `java17_request_internal_identity` | — | A request to a sensitive path presents the user agent that Nacos servers use among themselves, a known way around Nacos's login. |
| `java8_request_java_bean_pollution`, `java11_request_java_bean_pollution`, `java17_request_java_bean_pollution` | The name of a request parameter leads to the application's class loader, as in the Spring4Shell attack. | — |
| `java8_request_jndi_lookup`, `java11_request_jndi_lookup`, `java17_request_jndi_lookup` | A parameter or header holds a JNDI lookup of a remote address, such as the ${jndi:ldap://...} text of Log4Shell. | — |
| `java8_request_json_patch_expression`, `java11_request_json_patch_expression`, `java17_request_json_patch_expression` | The path in a JSON Patch request holds an expression that would run code if the application evaluated it. | — |
| `java8_request_jwt_verification_failure`, `java11_request_jwt_verification_failure`, `java17_request_jwt_verification_failure` | — | In DataEase, a request goes on to the application although the check of its login token (JWT) failed. |
| `java8_request_message_selector_expression`, `java11_request_message_selector_expression`, `java17_request_message_selector_expression` | The filter of a message subscription (a STOMP selector) holds an expression that would run code if the application evaluated it. | — |
| `java8_request_ogc_filter_sql_injection`, `java11_request_ogc_filter_sql_injection`, `java17_request_ogc_filter_sql_injection` | A filter sent to a map service, such as GeoServer, holds SQL syntax that could change the database query. | — |
| `java8_request_path_confusion`, `java11_request_path_confusion`, `java17_request_path_confusion` | The request path is written so that two parts of the application can read it differently, for example with encoded slashes or dots, which can get around access checks. | Paths that TeamCity normally uses do not count. |
| `java8_request_plot_command_injection`, `java11_request_plot_command_injection`, `java17_request_plot_command_injection` | A parameter of a plotting page, such as the one OpenTSDB passes to Gnuplot, holds an instruction that runs a command. | — |
| `java8_request_remote_content_stream`, `java11_request_remote_content_stream`, `java17_request_remote_content_stream` | — | A request gives Apache Solr a file or remote address to read its content from, or turns that feature on. |
| `java8_request_remote_import_script_write`, `java11_request_remote_import_script_write`, `java17_request_remote_import_script_write` | — | A request asks the application to import a file from a remote address and save it under the name of a server script. |
| `java8_request_remote_job_submission`, `java11_request_remote_job_submission`, `java17_request_remote_job_submission` | — | Spark or YARN accepts a job from a user without the role to submit. |
| `java8_request_repository_webroot_write`, `java11_request_repository_webroot_write`, `java17_request_repository_webroot_write` | — | A request sets a storage location, such as an Elasticsearch snapshot repository, to a folder that the web server runs scripts from. |
| `java8_request_scheduler_shell_job`, `java11_request_scheduler_shell_job`, `java17_request_scheduler_shell_job` | — | A request gives a job scheduler, such as XXL-JOB, a job of a shell type together with the script to run. |
| `request_semantic_decision` | The optional decision model judged a suspicious request, from its path, parameters and headers, to be an attack. | — |
| `java8_request_serialized_client_state`, `java11_request_serialized_client_state`, `java17_request_serialized_client_state` | The page state that a request sends back, such as the JSF view state, holds a serialized Java object. | — |
| `java8_request_server_side_script_put`, `java11_request_server_side_script_put`, `java17_request_server_side_script_put` | An HTTP PUT request asks to store a file with the name of a server script, such as .jsp. | — |
| `java8_request_session_file_deserialization`, `java11_request_session_file_deserialization`, `java17_request_session_file_deserialization` | — | The session ID looks like a file path, for example with a slash or a leading dot. Where sessions are kept in files, it makes the server deserialize a file the attacker placed. |
| `java8_request_setup_state_reset`, `java11_request_setup_state_reset`, `java17_request_setup_state_reset` | — | A request parameter tries to mark the application as not set up yet, which would let anyone run its setup again. Confluence had this flaw. |
| `java8_request_template_loader_enable`, `java11_request_template_loader_enable`, `java17_request_template_loader_enable` | — | A request changes the settings of a template engine so that templates can be loaded from request parameters, the first step of a known attack on Apache Solr. |
| `java8_request_template_parameter`, `java11_request_template_parameter`, `java17_request_template_parameter` | A parameter or body field holds template code that would run code if the application rendered it. | — |
| `java8_request_template_source`, `java11_request_template_source`, `java17_request_template_source` | A request to a template or preview page names a template at a remote address or an unsafe path. | — |
| `java8_request_typed_parameter_deserialization`, `java11_request_typed_parameter_deserialization`, `java17_request_typed_parameter_deserialization` | — | The name of a request parameter states a Java class for its value, and it is a class that attacks use to run code. |
| `java8_request_typed_payload_deserialization`, `java11_request_typed_payload_deserialization`, `java17_request_typed_payload_deserialization` | — | The request body states a Java class to create, and it is a class that attacks use to run code. |
| `java8_request_upload_filename_override`, `java11_request_upload_filename_override`, `java17_request_upload_filename_override` | — | A request parameter replaces the name of an uploaded file with an unsafe path, as in the Struts flaw CVE-2023-50164. |
| `java8_request_xml_polymorphic_gadget`, `java11_request_xml_polymorphic_gadget`, `java17_request_xml_polymorphic_gadget` | — | The XML in the request body names a Java class that attacks use to run code when the XML is turned into objects. |
| `java8_request_xxe_payload`, `java11_request_xxe_payload`, `java17_request_xxe_payload` | A request parameter holds XML that asks the parser to load a file or a remote address. The rule reads the request only and does not confirm that the XML was parsed. | — |
| `java8_script_engine_runtime_execution`, `java11_script_engine_runtime_execution`, `java17_script_engine_runtime_execution` | A Groovy, MVEL or other script evaluated inside the application uses calls that run code or commands, or a command is started while it runs. | — |
| `java8_sql_derby_code_execution`, `java11_sql_derby_code_execution`, `java17_sql_derby_code_execution` | — | SQL sent to the Derby database installs a Java archive, changes where the database loads classes from, or defines a routine written in Java. |
| `java8_sql_h2_code_execution`, `java11_sql_h2_code_execution`, `java17_sql_h2_code_execution` | — | SQL sent to the H2 database runs a script or defines a function that holds Java code. |
| `java8_sql_identifier_injection`, `java11_sql_identifier_injection`, `java17_sql_identifier_injection` | Text that the application puts into a query as a column or table name, or through a raw MyBatis ${} placeholder, holds SQL syntax. | In MyBatis, the SQL syntax must come from a raw ${} placeholder. |
| `sql_semantic_decision` | The optional decision model judged a suspicious SQL query, from its text and the request, to be an attack. | — |
| `java8_sql_statement_injection`, `java11_sql_statement_injection`, `java17_sql_statement_injection` | Request input changed the structure of a SQL query, or the query itself looks injected, for example with a condition that is always true. Reported by the agents for Java 8, 11 and 17. | — |
| `java8_ssrf_cloud_metadata`, `java11_ssrf_cloud_metadata`, `java17_ssrf_cloud_metadata` | — | The application connects to the address where cloud providers serve a machine's metadata, which can hold access keys. |
| `java8_ssrf_common`, `java11_ssrf_common`, `java17_ssrf_common` | The application connects to a domain that testers and attackers use to confirm that their code ran. | — |
| `java8_ssrf_loopback_admin`, `java11_ssrf_loopback_admin`, `java17_ssrf_loopback_admin` | The request makes the application open an administration page on its own machine. Reported by the agents for Java 8, 11 and 17. | — |
| `java8_ssrf_obfuscate`, `java11_ssrf_obfuscate`, `java17_ssrf_obfuscate` | The application connects to a host written in an unusual way, such as an IP address as one number, or to a malformed URL. Attacks do this to get past address checks. | — |
| `java8_ssrf_protocol`, `java11_ssrf_protocol`, `java17_ssrf_protocol` | The application opens a URL with a protocol that attacks use to reach files or internal services, such as gopher, dict or jar. | — |
| `java8_ssrf_request_parameter_url`, `java11_ssrf_request_parameter_url`, `java17_ssrf_request_parameter_url` | The request chooses the address the application connects to, and it is an internal one. | — |
| `ssrf_semantic_decision` | The optional decision model judged a suspicious outgoing connection, from its destination and the request, to be an attack. | — |
| `java8_writeFile_generated_script`, `java11_writeFile_generated_script`, `java17_writeFile_generated_script` | The application writes a script file that runs commands, and its content or path comes from the request. | — |
| `writeFile_semantic_decision` | The optional decision model judged a suspicious file write, from the path and the request, to be an attack. | — |
| `java8_xml_decoder_runtime_execution`, `java11_xml_decoder_runtime_execution`, `java17_xml_decoder_runtime_execution` | XML read by Java's XMLDecoder, which can call any method, starts a command. | — |
| `java8_xml_decoder_script_file_write`, `java11_xml_decoder_script_file_write`, `java17_xml_decoder_script_file_write` | XML read by Java's XMLDecoder, which can call any method, opens a server script such as .jsp for writing. | — |
| `java8_xpath_runtime`, `java11_xpath_runtime`, `java17_xpath_runtime` | An XPath expression uses calls that run Java code or commands, or a command is started while one is evaluated. | — |
| `java8_xxe_external_entity_protocol`, `java11_xxe_external_entity_protocol`, `java17_xxe_external_entity_protocol` | An XML document makes the parser load something from another place, such as a web address or a network share. | — |
| `xxe_semantic_decision` | The optional decision model judged a suspicious external reference in an XML document, from its address and the request, to be an attack. | — |

## Defined, not wired

None. Every primary rule id in the [general catalog](../rules/general.json) and
[product-specific catalog](../rules/product.json) is wired to at least one hook module
(verified statically against the sources by `scripts/test_rule_cases.py`).

## Algorithm signatures asserted in acceptance scripts

Each rule id of the [catalog](../rules/) that a runtime or Vulhub acceptance script writes as a whole token:
as the algorithm of an expected event, as the argument of a helper that checks one, or in a list the script
loops over, such as the JDK 25 suite's `required_algorithms`. Runtime evidence for individual environments is
tracked in the [Vulhub coverage ledger](../../docs/development/vulhub-coverage.md).

- `archive_traversal`
- `command_config_injection`
- `command_config_listener`
- `command_error`
- `command_userinput`
- `deserialization_blacklist`
- `deserialization_cluster_message`
- `deserialization_gadget`
- `deserialization_jms_object_message`
- `deserialization_logging_message`
- `deserialization_polymorphic_type`
- `deserialization_remoting_transport`
- `deserialization_rmi_transport`
- `deserialization_session_file`
- `deserialization_signed_object`
- `deserialization_webflow_state`
- `directory_userinput`
- `dns_blacklist`
- `el_runtime`
- `eval_regex`
- `fileUpload_java_archive`
- `fileUpload_multipart_exe`
- `fileUpload_multipart_expression`
- `fileUpload_multipart_html`
- `fileUpload_multipart_script`
- `fileUpload_path_traversal`
- `fileUpload_webdav`
- `include_protocol`
- `include_userinput`
- `java11_archive_entry_traversal_write`
- `java11_command_execution_exploit_primitive`
- `java11_command_execution_shell_meta`
- `java11_deserialization_gadget_class`
- `java11_deserialization_protocol_class`
- `java11_file_script_write`
- `java11_file_sensitive_read`
- `java11_java_compile_runtime_execution`
- `java11_jdbc_derby_code_loading`
- `java11_jdbc_h2_code_execution`
- `java11_jdbc_mysql_deserialization`
- `java11_jmx_remote_config_source`
- `java11_jmx_script_file_write`
- `java11_jndi_remote_lookup`
- `java11_request_default_jwt_secret`
- `java11_request_java_bean_pollution`
- `java11_request_typed_payload_deserialization`
- `java11_script_engine_runtime_execution`
- `java11_ssrf_loopback_admin`
- `java11_xml_decoder_runtime_execution`
- `java11_xml_decoder_script_file_write`
- `java11_xxe_external_entity_protocol`
- `java17_archive_entry_traversal_write`
- `java17_command_execution_exploit_primitive`
- `java17_command_execution_shell_meta`
- `java17_deserialization_gadget_class`
- `java17_file_script_write`
- `java17_file_sensitive_read`
- `java17_java_compile_runtime_execution`
- `java17_jdbc_derby_code_loading`
- `java17_jdbc_h2_code_execution`
- `java17_jdbc_mysql_deserialization`
- `java17_jmx_remote_config_source`
- `java17_jndi_remote_lookup`
- `java17_request_debug_process_launch`
- `java17_request_expression_parameter`
- `java17_request_internal_forward`
- `java17_request_jwt_verification_failure`
- `java17_request_ogc_filter_sql_injection`
- `java17_request_path_confusion`
- `java17_request_template_parameter`
- `java17_request_typed_payload_deserialization`
- `java17_script_engine_runtime_execution`
- `java17_ssrf_loopback_admin`
- `java17_ssrf_request_parameter_url`
- `java17_xml_decoder_runtime_execution`
- `java17_xml_decoder_script_file_write`
- `java17_xxe_external_entity_protocol`
- `java8_archive_entry_traversal_write`
- `java8_classloader_remote_codebase`
- `java8_command_execution_exploit_primitive`
- `java8_command_execution_shell_meta`
- `java8_deserialization_fastjson_resource_url`
- `java8_deserialization_gadget_class`
- `java8_directory_userinput`
- `java8_el_runtime_execution`
- `java8_file_generated_plot_script_command`
- `java8_file_script_write`
- `java8_file_sensitive_read`
- `java8_jaas_jndi_remote_provider`
- `java8_java_compile_runtime_execution`
- `java8_jdbc_derby_code_loading`
- `java8_jdbc_h2_code_execution`
- `java8_jdbc_mysql_deserialization`
- `java8_jexl_runtime_execution`
- `java8_jmx_remote_config_source`
- `java8_jndi_remote_lookup`
- `java8_request_default_crypto_cookie`
- `java8_request_dynamic_script_config`
- `java8_request_empty_credential_bypass`
- `java8_request_expression_parameter`
- `java8_request_expression_parameter_name`
- `java8_request_expression_path`
- `java8_request_forged_include_attribute`
- `java8_request_internal_identity`
- `java8_request_jndi_lookup`
- `java8_request_json_patch_expression`
- `java8_request_message_selector_expression`
- `java8_request_path_confusion`
- `java8_request_remote_import_script_write`
- `java8_request_remote_job_submission`
- `java8_request_server_side_script_put`
- `java8_request_session_file_deserialization`
- `java8_request_template_source`
- `java8_request_typed_parameter_deserialization`
- `java8_request_typed_payload_deserialization`
- `java8_request_xml_polymorphic_gadget`
- `java8_script_engine_runtime_execution`
- `java8_sql_derby_code_execution`
- `java8_sql_h2_code_execution`
- `java8_sql_identifier_injection`
- `java8_ssrf_loopback_admin`
- `java8_xml_decoder_runtime_execution`
- `java8_xml_decoder_script_file_write`
- `java8_xxe_external_entity_protocol`
- `java_compile_runtime`
- `javascript_runtime`
- `jdbc_h2_init`
- `jdbc_mysql_deserialization`
- `jexl_runtime`
- `jiffle_runtime`
- `jmx_remote_config`
- `jndi_disable_all`
- `link_webshell`
- `loadLibrary_unc`
- `ognl_blacklist`
- `ognl_length_limit`
- `readFile_argument_expansion`
- `readFile_unwanted`
- `readFile_userinput`
- `readFile_userinput_http`
- `readFile_userinput_unwanted`
- `rename_webshell`
- `request_debug_process_launch`
- `request_default_credential`
- `request_default_crypto_cookie`
- `request_default_jwt_secret`
- `request_dynamic_script_config`
- `request_empty_credential_bypass`
- `request_expression_header`
- `request_expression_parameter`
- `request_expression_parameter_name`
- `request_expression_path`
- `request_forged_include_attribute`
- `request_internal_forward`
- `request_internal_identity`
- `request_internal_resource`
- `request_java_bean_pollution`
- `request_jndi_lookup`
- `request_json_patch_expression`
- `request_jwt_verification_failure`
- `request_message_selector_expression`
- `request_ogc_filter_sql_injection`
- `request_path_confusion`
- `request_plot_command_injection`
- `request_remote_content_stream`
- `request_remote_import_script_write`
- `request_repository_webroot_write`
- `request_scheduler_shell_job`
- `request_serialized_client_state`
- `request_server_side_script_put`
- `request_setup_state_reset`
- `request_template_loader_enable`
- `request_template_parameter`
- `request_template_source`
- `request_typed_parameter_deserialization`
- `request_typed_payload_deserialization`
- `request_upload_filename_override`
- `request_xml_polymorphic_gadget`
- `request_xxe_payload`
- `script_runtime`
- `spel_runtime`
- `spring_remote_config`
- `sql_derby_code_execution`
- `sql_exception`
- `sql_h2_code_execution`
- `sql_policy`
- `sql_regex`
- `sql_userinput`
- `ssrf_aws`
- `ssrf_common`
- `ssrf_obfuscate`
- `ssrf_protocol`
- `ssrf_userinput`
- `template_runtime`
- `webshell_callable`
- `webshell_command`
- `webshell_eval`
- `webshell_file_put_contents`
- `webshell_ld_preload`
- `writeFile_config_path`
- `writeFile_generated_script`
- `writeFile_reflect`
- `writeFile_script`
- `xml_decoder_runtime`
- `xml_decoder_webshell`
- `xpath_runtime`
- `xxe_file`
- `xxe_protocol`

## Rules the JDK 25 runtime suite requires

[`acceptance/runtime/java25.sh`](../acceptance/runtime/java25.sh) fails unless the protected log of every Tomcat
line it runs holds a block event for each identifier in its `required_algorithms` array:

- `request_internal_identity`
- `request_default_jwt_secret`
- `request_jwt_verification_failure`
- `request_default_crypto_cookie`
- `request_serialized_client_state`
- `request_empty_credential_bypass`
- `request_setup_state_reset`
- `request_server_side_script_put`
- `request_upload_filename_override`
- `request_scheduler_shell_job`
- `request_debug_process_launch`
- `request_dynamic_script_config`
- `request_message_selector_expression`
- `request_expression_header`
- `request_jndi_lookup`
- `request_expression_parameter`
- `request_ogc_filter_sql_injection`
- `request_json_patch_expression`
- `request_expression_parameter_name`
- `request_expression_path`
- `request_xxe_payload`
- `request_typed_parameter_deserialization`
- `request_typed_payload_deserialization`
- `request_xml_polymorphic_gadget`
- `request_template_parameter`
- `request_template_loader_enable`
- `request_template_source`
- `request_remote_content_stream`
- `request_remote_import_script_write`
- `request_repository_webroot_write`
- `request_plot_command_injection`
- `request_internal_forward`
- `request_java_bean_pollution`
- `request_path_confusion`
- `request_internal_resource`
- `request_forged_include_attribute`
- `command_userinput`
- `command_error`
- `command_config_listener`
- `command_config_injection`
- `readFile_userinput`
- `readFile_userinput_http`
- `readFile_userinput_unwanted`
- `readFile_unwanted`
- `readFile_argument_expansion`
- `writeFile_script`
- `writeFile_reflect`
- `writeFile_config_path`
- `writeFile_generated_script`
- `directory_userinput`
- `ssrf_userinput`
- `ssrf_aws`
- `ssrf_common`
- `ssrf_obfuscate`
- `ssrf_protocol`
- `dns_blacklist`
- `jndi_disable_all`
- `spring_remote_config`
- `jmx_remote_config`
- `sql_userinput`
- `sql_policy`
- `sql_regex`
- `sql_exception`
- `sql_h2_code_execution`
- `jdbc_h2_init`
- `sql_derby_code_execution`
- `jdbc_mysql_deserialization`
- `deserialization_blacklist`
- `deserialization_gadget`
- `deserialization_cluster_message`
- `deserialization_logging_message`
- `deserialization_webflow_state`
- `deserialization_rmi_transport`
- `deserialization_remoting_transport`
- `deserialization_jms_object_message`
- `deserialization_signed_object`
- `deserialization_session_file`
- `deserialization_polymorphic_type`
- `xml_decoder_runtime`
- `xml_decoder_webshell`
- `xxe_protocol`
- `xxe_file`
- `include_userinput`
- `include_protocol`
- `fileUpload_multipart_script`
- `fileUpload_multipart_expression`
- `fileUpload_path_traversal`
- `fileUpload_multipart_exe`
- `fileUpload_java_archive`
- `fileUpload_webdav`
- `rename_webshell`
- `link_webshell`
- `archive_traversal`
- `ognl_blacklist`
- `ognl_length_limit`
- `spel_runtime`
- `jexl_runtime`
- `el_runtime`
- `javascript_runtime`
- `jiffle_runtime`
- `script_runtime`
- `xpath_runtime`
- `java_compile_runtime`
- `template_runtime`
- `eval_regex`
- `loadLibrary_unc`
- `webshell_eval`
- `webshell_command`
- `webshell_file_put_contents`
- `webshell_callable`
- `webshell_ld_preload`

### Other primary rules a probe checks

These primary-agent rules are not in that array. A [packaged-agent probe](../probes/run.py) names each one
in its check; the probe runs against the built agent JAR.

| Rule | Probes |
|------|--------|
| `classloader_remote` | [rmi-codebase](../probes/rmi-codebase/) |
| `command_common` | [process-launch](../probes/process-launch/) |
| `command_dnslog` | [process-launch](../probes/process-launch/) |
| `command_reflect` | [process-launch](../probes/process-launch/) |
| `command_spring_remote_init` | [spring-process](../probes/spring-process/) |
| `deleteFile_userinput` | [file-read](../probes/file-read/) |
| `deserialization_hessian_type` | [hessian-allocation](../probes/hessian-allocation/) |
| `deserialization_http_invoker` | [http-invoker](../probes/http-invoker/) |
| `deserialization_http_object_stream` | [http-invoker](../probes/http-invoker/) |
| `deserialization_protocol_class` | [openwire-throwable](../probes/openwire-throwable/) |
| `deserialization_rmi_registry_bind` | [rmi-registration-policy](../probes/rmi-registration-policy/) |
| `deserialization_xmlrpc_serialized` | [http-invoker](../probes/http-invoker/) |
| `directory_reflect` | [file-read](../probes/file-read/) |
| `directory_unwanted` | [file-read](../probes/file-read/) |
| `jmx_file_write` | [jmx-dispatch](../probes/jmx-dispatch/) |
| `jndi_jaas_config` | [jndi-route](../probes/jndi-route/) |
| `request_default_credential` | [servlet-admission](../probes/servlet-admission/) |
| `request_remote_job_submission` | [spark-submit](../probes/spark-submit/), [yarn-submit](../probes/yarn-submit/) |
| `request_scanner` | [servlet-admission](../probes/servlet-admission/) |
| `response_dataLeak` | [servlet-admission](../probes/servlet-admission/) |
| `sql_identifier_injection` | [mybatis-mapping](../probes/mybatis-mapping/) |
| `writeFile_NTFS` | [file-streams](../probes/file-streams/) |
| `xss_echo` | [servlet-admission](../probes/servlet-admission/) |
| `xss_userinput` | [servlet-admission](../probes/servlet-admission/) |

## Tested vulnerability matrix

End-to-end acceptance scenarios that run a real vulnerable application under
the agent. Counts by JDK line:

| JDK | Scenarios |
|-----|----------:|
| java7-legacy | 9 |
| java8 | 99 |
| java11 | 10 |
| java17 | 12 |
| java21 | 3 |
| java6-legacy | 5 |
| unknown | 1 |
| **total** | **139** |

123 of the 139 scripts run the exploit against a JVM an agent line supports.
The other 16 show a boundary and no block: the 14 `java6-legacy` and `java7-legacy`
scripts show an agent line skipping on an old JVM, which then runs unprotected, and the setup or licence
scripts show a payload held behind a setup state.

Top application families by scenario count:

| Application | Scenarios |
|-------------|----------:|
| struts2 | 19 |
| spring | 10 |
| weblogic | 7 |
| ofbiz | 6 |
| activemq | 5 |
| elasticsearch | 5 |
| solr | 5 |
| coldfusion | 4 |
| geoserver | 4 |
| nexus | 4 |
| tomcat | 4 |
| dataease | 3 |
| h2 | 3 |
| jboss | 3 |
| jenkins | 3 |
| jetty | 3 |
| rmi | 3 |
| druid | 2 |
| fastjson | 2 |
| flink | 2 |

<details><summary>Full scenario list</summary>

### java7-legacy (9)

- activemq-3088
- activemq-5254
- jackson
- jboss-12149
- jboss-7504
- jboss-jmxinvoker
- mojarra-viewstate
- spring-webflow
- tomcat8-manager

### java8 (99)

- aj-report
- apereo-cas-415
- coldfusion-3066
- cxf
- druid
- druid-25194
- dubbo
- elasticsearch-110216
- elasticsearch-1427
- elasticsearch-3120
- elasticsearch-3337
- elasticsearch-5531
- fastjson
- fastjson-1283
- flink
- flink-17519
- glassfish-1000028
- h2-10054
- h2-23221
- h2-42392
- hadoop-yarn
- jenkins-1000353
- jenkins-1000861
- jetty-28164
- jetty-28169
- jetty-34429
- jira-11581-setup-boundary
- jmeter-1297
- kkfileview
- liferay-7961
- linkis-44645
- log4j-5645
- log4j-solr
- metersphere-45788
- metersphere-plugin
- nacos
- nacos-29441
- neo4j-34371
- nexus-10199
- nexus-10204
- nexus-4956
- nexus-7238
- ofbiz-38856
- ofbiz-45195
- ofbiz-45507
- ofbiz-49070
- ofbiz-51467
- ofbiz-9496
- opentsdb
- rmi-codebase
- rmi-registry-bypass
- rmi-registry-direct
- rocketmq
- rocketmq-37582
- shiro
- shiro-4437
- skywalking
- solr-dataimport
- solr-remotestreaming
- solr-runexec
- solr-velocity
- solr-xxe
- spark
- spring-data-commons
- spring-data-rest
- spring-function
- spring-gateway
- spring-messaging
- spring-security-22978
- spring-security-oauth
- struts2-s2001
- struts2-s2005
- struts2-s2007
- struts2-s2008
- struts2-s2009
- struts2-s2012
- struts2-s2013
- struts2-s2015
- struts2-s2016
- struts2-s2032
- struts2-s2045
- struts2-s2046
- struts2-s2048
- struts2-s2052
- struts2-s2053
- struts2-s2057
- struts2-s2059
- struts2-s2061
- tomcat-12615
- tomcat-1938
- tomcat-24813
- tomcat-34486
- unomi
- weblogic-14883
- weblogic-21839
- weblogic-2894
- xstream-21351
- xstream-29505
- xxljob

### java11 (10)

- activemq
- activemq-46604
- coldfusion-26360
- coldfusion-29300
- hertzbeat
- hugegraph
- hugegraph-43441
- metabase-38646
- metabase-41277
- spring

### java17 (12)

- activemq
- geoserver
- geoserver-24816
- geoserver-25157
- geoserver-40822
- jenkins-23897
- jimureport
- openfire
- spring-boot-jetty
- struts2-upload
- teamcity-27198
- teamcity-42793

### java21 (3)

- dataease-32966
- dataease-49001
- dataease-56511

### java6-legacy (5)

- coldfusion-2861
- weblogic-10271
- weblogic-2628
- weblogic-uddi-ssrf
- weblogic-weak-password

### unknown (1)

- confluence-setup-boundaries

</details>


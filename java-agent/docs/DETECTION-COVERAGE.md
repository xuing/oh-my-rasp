# OhMyRASP Detection Coverage

> **Generated** by `scripts/gen-detection-coverage.py` — derived from the agent
> sources and acceptance suite, not written by hand. Re-run after changing hooks,
> detectors, or acceptance scripts. `--check` fails CI when this file is stale.

## Summary

| Metric | Count |
|--------|------:|
| Hook families (instrumentation points) | 37 |
| Detector capabilities (public `detect*` entry points) | 64 |
| Algorithm signatures asserted in acceptance scripts | 191 |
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
| `archive_traversal` | An archive entry and its destination cross the extraction boundary. | — |
| `base64_avx512_tail_underflow` | — | The candidate input shape targets a particular JDK Base64 decoder implementation. |
| `classloader_remote` | URLClassLoader hands bytes from a covered remote origin to class definition, or the JDK RMI provider selects its codebase-loader branch. | — |
| `command_common` | Recognized direct or literal shell file-reader operands select a listed path. Other shell programs are checked for command indicators. | — |
| `command_config_injection` | — | RocketMQ filter-server ownership of a process launch supplies the configuration context. |
| `command_config_listener` | — | The Apache Solr executable-listener implementation appears on the process stack. |
| `command_dnslog` | A directly launched network tool names a listed callback host in a recognized destination argument. | — |
| `command_error` | Command text matches a configured or built-in suspicious-command, shell-syntax or callback-domain indicator. | — |
| `command_reflect` | Explicit policy selects reflective dispatch at the process API. | — |
| `command_semantic_decision` | Optional semantic decision model evaluated suspicious OS process invocation context via the daemon broker. | — |
| `command_spring_remote_init` | — | HTTP-backed Spring XML supplied the lifecycle setting and Spring dispatched ProcessBuilder.start on that same bean at the JVM process handoff. |
| `command_userinput` | Request input matches control syntax in the selected inline shell program. File and positional arguments retain their roles. | — |
| `deleteFile_userinput` | A request-selected host entry escapes the configured deletion root. Exact absolute-path matches can also be selected explicitly by policy. | — |
| `deserialization_blacklist` | — | Known class families, type-resolution behavior or unmarshaller implementations affect the judgment. |
| `deserialization_cluster_message` | — | Known cluster, logging or remoting implementation frames supply transport provenance. |
| `deserialization_fastjson_resource_url` | — | Fastjson autoType resolves a URL-shaped class resource. |
| `deserialization_gadget` | — | Known class families, type-resolution behavior or unmarshaller implementations affect the judgment. |
| `deserialization_hessian_type` | — | A built-in Hessian decoder selects a class covered by the allocation policy for reflection or Unsafe allocation. |
| `deserialization_http_invoker` | — | An explicitly selected policy governs a Spring HTTP Invoker exporter calling ObjectInputStream.readObject for a remote invocation. |
| `deserialization_http_object_stream` | An explicitly selected policy governs reads from an ObjectInputStream constructed directly over a servlet input stream. | — |
| `deserialization_jms_object_message` | Object deserialization is correlated with a particular messaging or RPC transport. | — |
| `deserialization_logging_message` | — | Known cluster, logging or remoting implementation frames supply transport provenance. |
| `deserialization_polymorphic_type` | — | Known class families, type-resolution behavior or unmarshaller implementations affect the judgment. |
| `deserialization_protocol_class` | — | The constructor selected for an OpenWire exception belongs to a class outside the Throwable hierarchy. |
| `deserialization_remoting_transport` | — | Known cluster, logging or remoting implementation frames supply transport provenance. |
| `deserialization_rmi_registry_bind` | An explicit policy governs remote RMI Registry bind and rebind operations carrying a proxy or reference type. | — |
| `deserialization_rmi_transport` | Object deserialization is correlated with a particular messaging or RPC transport. | — |
| `deserialization_semantic_decision` | Optional semantic decision model evaluated suspicious deserialization context via the daemon broker. | — |
| `deserialization_session_file` | — | The judgment assumes file-backed session persistence and suspicious session-ID semantics. |
| `deserialization_signed_object` | — | Known cluster, logging or remoting implementation frames supply transport provenance. |
| `deserialization_webflow_state` | — | Spring Web Flow state restoration supplies the deserialization context. |
| `deserialization_xmlrpc_serialized` | — | An explicitly selected policy governs Apache XML-RPC reading a serialized extension value through ObjectInputStream. |
| `directory_reflect` | Explicit directory policy selects a dispatch mechanism or a filesystem location. | — |
| `directory_unwanted` | Explicit directory policy selects a dispatch mechanism or a filesystem location. | — |
| `directory_userinput` | A request-selected directory is listed. The evidence distinguishes the protected target, a selected walk and a path-only policy. | — |
| `dns_blacklist` | A DNS name matches a configured or built-in domain indicator. | — |
| `el_runtime` | Runtime execution primitives occur in an expression or execution is observed under an evaluator. A library hook identifies the evaluation context. | — |
| `eval_regex` | The operator supplies a pattern to match against evaluation input or SQL. | — |
| `expression_runtime` | Runtime execution primitives occur in an expression or execution is observed under an evaluator. A library hook identifies the evaluation context. | — |
| `expression_semantic_decision` | Optional semantic decision model evaluated suspicious expression or script evaluation context via the daemon broker. | — |
| `fileUpload_java_archive` | The application declares deployment authorization and the request supplies an archive. Deployment-context metadata alone requires explicit policy. | — |
| `fileUpload_multipart_exe` | A submitted filename suggests executable, script or active web content. Its suffix alone does not establish execution. | — |
| `fileUpload_multipart_expression` | An upload filename contains expression-language indicators. | — |
| `fileUpload_multipart_html` | A submitted filename suggests executable, script or active web content. Its suffix alone does not establish execution. | — |
| `fileUpload_multipart_script` | A submitted filename suggests executable, script or active web content. Its suffix alone does not establish execution. | — |
| `fileUpload_path_traversal` | The submitted filename contains path-escape indicators. | — |
| `fileUpload_semantic_decision` | Optional semantic decision model evaluated suspicious file upload context via the daemon broker. | — |
| `fileUpload_webdav` | A WebDAV-style operation targets a script or an unsafe filesystem destination. | — |
| `include_protocol` | An include target is checked for an external protocol or request-derived path. | — |
| `include_userinput` | An include target is checked for an external protocol or request-derived path. | — |
| `java_compile_runtime` | Java source presented to the compiler contains runtime execution primitives. | — |
| `javascript_runtime` | Runtime execution primitives occur in an expression or execution is observed under an evaluator. A library hook identifies the evaluation context. | — |
| `jdbc_derby_code_loading` | — | Derby connection options enable driver-specific Java code loading. |
| `jdbc_h2_init` | — | H2 connection initialization is interpreted using that driver’s URL semantics. |
| `jdbc_mysql_deserialization` | — | Execution or deserialization depends on the selected database driver's options or SQL extensions. |
| `jexl_runtime` | Runtime execution primitives occur in an expression or execution is observed under an evaluator. A library hook identifies the evaluation context. | — |
| `jiffle_runtime` | Runtime execution primitives occur in an expression or execution is observed under an evaluator. A library hook identifies the evaluation context. | — |
| `jmx_file_write` | A synchronous MBean argument names the same script destination that the JDK opens for writing. The event records a write-open attempt. | — |
| `jmx_remote_config` | A resolved JMX invocation carries a location expression with configuration indicators. | Compound broker configuration sources include XBean or Spring location expressions. |
| `jndi_disable_all` | A lookup uses a URL scheme listed by the naming policy. Runtime events identify scheme selection or direct URL-provider lookup. | — |
| `jndi_jaas_config` | The JDK JNDI login module performs a lookup for which the naming router selects a listed URL scheme. | — |
| `jndi_semantic_decision` | Optional semantic decision model evaluated suspicious JNDI lookup context via the daemon broker. | — |
| `link_webshell` | A link or rename selects a script-like destination. | — |
| `loadLibrary_unc` | A native library load selects a network share. | — |
| `ognl_blacklist` | — | The OGNL policy uses engine-specific syntax or a configured expression-length limit. |
| `ognl_length_limit` | — | The OGNL policy uses engine-specific syntax or a configured expression-length limit. |
| `ognl_runtime` | Runtime execution primitives occur in an expression or execution is observed under an evaluator. A library hook identifies the evaluation context. | — |
| `readFile_argument_expansion` | — | The argument parser's file-expansion convention determines whether a request selected a file. |
| `readFile_outsideWebroot` | File-read policies use location, remote address or request selection as evidence. | — |
| `readFile_semantic_decision` | Optional semantic decision model evaluated suspicious file read context via the daemon broker. | — |
| `readFile_unwanted` | File-read policies use location, remote address or request selection as evidence. | — |
| `readFile_userinput` | Request input selects a host-file read. Path-only matches require explicit policy. | — |
| `readFile_userinput_http` | File-read policies use location, remote address or request selection as evidence. | — |
| `readFile_userinput_unwanted` | File-read policies use location, remote address or request selection as evidence. | — |
| `rename_webshell` | A link or rename selects a script-like destination. | — |
| `request_debug_process_launch` | Request route, method and fields suggest a debug process-launch operation. No process receipt is required. | — |
| `request_default_credential` | — | Known administrative credentials, encryption keys or signing secrets depend on the product and credential format. |
| `request_default_crypto_cookie` | — | Known administrative credentials, encryption keys or signing secrets depend on the product and credential format. |
| `request_default_jwt_secret` | — | Known administrative credentials, encryption keys or signing secrets depend on the product and credential format. |
| `request_dynamic_script_config` | — | Application configuration fields select executable scripts or enable a template loader. |
| `request_empty_credential_bypass` | — | The meaning of a bypass flag or setup-state field depends on the application's access-control contract. |
| `request_expression_header` | An HTTP field or path contains expression or template syntax. These are input indicators. | — |
| `request_expression_parameter` | An HTTP field or path contains expression or template syntax. These are input indicators. | — |
| `request_expression_parameter_name` | An HTTP field or path contains expression or template syntax. These are input indicators. | — |
| `request_expression_path` | An HTTP field or path contains expression or template syntax. These are input indicators. | — |
| `request_forged_include_attribute` | The decision uses servlet include attributes and the request context. | A Liferay portal dispatch is a product-specific normal-include exclusion. |
| `request_internal_forward` | Route and parameter conventions suggest an internal forward or an external template source. | — |
| `request_internal_identity` | — | The request presents a Nacos internal-service identity. Maintenance routes and control-path conventions affect the decision. |
| `request_internal_resource` | Alternative interpretations of the request target expose protected web resources or ambiguous path structure. | — |
| `request_java_bean_pollution` | A request binding name refers to Java class-loader metadata. | — |
| `request_jndi_lookup` | Request text contains naming-lookup or XML entity syntax. Transport opening is unconfirmed. | — |
| `request_json_patch_expression` | A JSON Patch path contains an expression indicator. | — |
| `request_jwt_verification_failure` | — | The DataEase authentication filter hands the same request to its chain after its selected credential fails verification. |
| `request_message_selector_expression` | A message-selector field contains runtime expression syntax. | — |
| `request_ogc_filter_sql_injection` | An OGC filter argument contains SQL-control indicators. JDBC execution is unconfirmed. | — |
| `request_path_confusion` | Alternative interpretations of the request target expose protected web resources or ambiguous path structure. | — |
| `request_plot_command_injection` | A plotting parameter contains a plot-interpreter command directive. | — |
| `request_remote_content_stream` | — | The meaning of stream, import or repository configuration fields depends on the application contract. |
| `request_remote_import_script_write` | — | The meaning of stream, import or repository configuration fields depends on the application contract. |
| `request_remote_job_submission` | — | Spark and YARN check their deployment-specific submit roles. Descriptor-only remote artifacts and YARN command indicators require explicit policy selection. |
| `request_repository_webroot_write` | — | The meaning of stream, import or repository configuration fields depends on the application contract. |
| `request_scanner` | Client-supplied scanner-like user-agent metadata requires an explicit algorithm policy. | — |
| `request_scheduler_shell_job` | — | Scheduler request fields select a shell-backed job type and supply its source. |
| `request_semantic_decision` | Optional semantic decision model evaluated suspicious HTTP request context via the daemon broker. | — |
| `request_serialized_client_state` | Client state in a request contains a Java object stream. | — |
| `request_server_side_script_put` | An HTTP PUT selects a script-like destination. | — |
| `request_setup_state_reset` | — | The meaning of a bypass flag or setup-state field depends on the application's access-control contract. |
| `request_sql_identifier_injection` | An explicitly selected policy inspects SQL-related request fields before any JDBC handoff. | — |
| `request_sql_sort_injection` | An explicitly selected policy inspects SQL-related request fields before any JDBC handoff. | — |
| `request_template_loader_enable` | — | Application configuration fields select executable scripts or enable a template loader. |
| `request_template_parameter` | An HTTP field or path contains expression or template syntax. These are input indicators. | — |
| `request_template_source` | Route and parameter conventions suggest an internal forward or an external template source. | — |
| `request_typed_parameter_deserialization` | — | Typed binding syntax and known classes or gadget families determine the match. |
| `request_typed_payload_deserialization` | — | Typed binding syntax and known classes or gadget families determine the match. |
| `request_upload_filename_override` | — | Upload-binding field conventions determine whether a filename can be overridden. |
| `request_xml_polymorphic_gadget` | — | Typed binding syntax and known classes or gadget families determine the match. |
| `request_xxe_payload` | Request text contains naming-lookup or XML entity syntax. Transport opening is unconfirmed. | — |
| `response_dataLeak` | An explicit response policy matches an identifier format in HTML, JSON or XML. The event records the identifier category. | — |
| `script_runtime` | Runtime execution primitives occur in an expression or execution is observed under an evaluator. A library hook identifies the evaluation context. | — |
| `spel_runtime` | Runtime execution primitives occur in an expression or execution is observed under an evaluator. A library hook identifies the evaluation context. | — |
| `spring_remote_config` | — | A Spring configuration-loading mechanism receives a remote location. |
| `sql_derby_code_execution` | — | Execution or deserialization depends on the selected database driver's options or SQL extensions. |
| `sql_exception` | JDBC evidence includes an error, a configured SQL policy or request-correlated query structure, depending on the identifier. | — |
| `sql_h2_code_execution` | — | Execution or deserialization depends on the selected database driver's options or SQL extensions. |
| `sql_identifier_injection` | SQL control syntax is correlated with an identifier or mapper substitution. | The MyBatis branch requires substitution provenance at statement handoff. |
| `sql_policy` | JDBC evidence includes an error, a configured SQL policy or request-correlated query structure, depending on the identifier. | — |
| `sql_regex` | The operator supplies a pattern to match against evaluation input or SQL. | — |
| `sql_semantic_decision` | Optional semantic decision model evaluated suspicious SQL statement context via the daemon broker. | — |
| `sql_userinput` | JDBC evidence includes an error, a configured SQL policy or request-correlated query structure, depending on the identifier. | — |
| `ssrf_aws` | — | Cloud metadata endpoints have provider-specific address and path semantics. |
| `ssrf_common` | Outbound connection evidence includes target, protocol, representation or request correlation. Some destination-only findings require explicit policy. | — |
| `ssrf_obfuscate` | Outbound connection evidence includes target, protocol, representation or request correlation. Some destination-only findings require explicit policy. | — |
| `ssrf_protocol` | Outbound connection evidence includes target, protocol, representation or request correlation. Some destination-only findings require explicit policy. | — |
| `ssrf_semantic_decision` | Optional semantic decision model evaluated suspicious outbound network destination context via the daemon broker. | — |
| `ssrf_userinput` | Outbound connection evidence includes target, protocol, representation or request correlation. Some destination-only findings require explicit policy. | — |
| `template_runtime` | Runtime execution primitives occur in an expression or execution is observed under an evaluator. A library hook identifies the evaluation context. | — |
| `webshell_callable` | The monitored operation involves a callable, command, evaluated text, file write or loader environment setting. The individual rule determines the required evidence. | — |
| `webshell_command` | The monitored operation involves a callable, command, evaluated text, file write or loader environment setting. The individual rule determines the required evidence. | — |
| `webshell_eval` | The monitored operation involves a callable, command, evaluated text, file write or loader environment setting. The individual rule determines the required evidence. | — |
| `webshell_file_put_contents` | The monitored operation involves a callable, command, evaluated text, file write or loader environment setting. The individual rule determines the required evidence. | — |
| `webshell_ld_preload` | The monitored operation involves a callable, command, evaluated text, file write or loader environment setting. The individual rule determines the required evidence. | — |
| `writeFile_NTFS` | Explicit policy selects a writable Windows open of a named data stream. The unnamed default stream uses ordinary base-file policy. | — |
| `writeFile_config_path` | — | RocketMQ configuration-persistence frames identify the file write. |
| `writeFile_generated_script` | A file-write decision uses a stream name, dispatch stack, script suffix or generated interpreter content. | — |
| `writeFile_reflect` | A file-write decision uses a stream name, dispatch stack, script suffix or generated interpreter content. | — |
| `writeFile_script` | A file-write decision uses a stream name, dispatch stack, script suffix or generated interpreter content. | — |
| `writeFile_semantic_decision` | Optional semantic decision model evaluated suspicious file write context via the daemon broker. | — |
| `xml_decoder_runtime` | JavaBeans XML decoding is correlated with runtime invocation or a script-file operation. | — |
| `xml_decoder_webshell` | JavaBeans XML decoding is correlated with runtime invocation or a script-file operation. | — |
| `xpath_runtime` | Runtime execution primitives occur in an expression or execution is observed under an evaluator. A library hook identifies the evaluation context. | — |
| `xss_echo` | An explicit response policy matches verbatim request markup in content supplied to the HTML response hook. | — |
| `xss_userinput` | An explicit policy can observe or deny markup indicators in submitted text before the application handles it. | — |
| `xxe_file` | An XML external entity refers to a file. | — |
| `xxe_protocol` | The XML parser selects an external protocol. At the instrumented transport boundary the agent can check local catalog provenance. | — |
| `xxe_semantic_decision` | Optional semantic decision model evaluated suspicious XML entity resolution context via the daemon broker. | — |

### Backport agents

| Algorithm identifier | Cross-product evidence | Product or component dependency |
|---|---|---|
| `java8_archive_entry_traversal_write`, `java11_archive_entry_traversal_write`, `java17_archive_entry_traversal_write` | An observed archive member selects an absolute or escaping relative host-write operand at a file API or Unix channel open. | — |
| `java8_base64_avx512_tail_underflow`, `java11_base64_avx512_tail_underflow`, `java17_base64_avx512_tail_underflow` | — | The input shape corresponds to a JDK decoder implementation defect. |
| `java8_classloader_remote_codebase`, `java11_classloader_remote_codebase`, `java17_classloader_remote_codebase` | URLClassLoader hands bytes from a covered remote origin to class definition, or the JDK RMI provider selects its codebase-loader branch. | — |
| `java8_command_dnslog`, `java11_command_dnslog`, `java17_command_dnslog` | A directly launched network tool names a listed callback host in a recognized destination argument. | — |
| `java8_command_error`, `java11_command_error`, `java17_command_error` | Command text matches a built-in suspicious shell-syntax indicator. | — |
| `java8_command_execution_exploit_primitive`, `java11_command_execution_exploit_primitive`, `java17_command_execution_exploit_primitive` | Process arguments or a deserialization context supply the evidence. Other branches use a product-specific caller. | decision_basis=configured_listener identifies the Solr executable listener. remote_bean_init_dispatch identifies a Spring initializer selected from HTTP-backed XML. Other component-specific callers share this ID with general process branches. |
| `java8_command_execution_shell_meta`, `java11_command_execution_shell_meta`, `java17_command_execution_shell_meta` | With decision_basis=request_shell_syntax, request input matches control syntax in the selected POSIX, cmd or PowerShell inline program. | decision_basis=configuration_launcher identifies the RocketMQ filter-server branch. The scheduler job branch records decision_basis=scheduled_script. |
| `command_semantic_decision` | Optional semantic decision model evaluated suspicious OS process invocation context via the daemon broker. | — |
| `deleteFile_userinput` | A request-selected deletion escapes a configured filesystem root. | — |
| `java8_deserialization_fastjson_resource_url`, `java11_deserialization_fastjson_resource_url`, `java17_deserialization_fastjson_resource_url` | — | Fastjson autoType reaches a URL-shaped resource lookup. |
| `java8_deserialization_gadget_class`, `java11_deserialization_gadget_class`, `java17_deserialization_gadget_class` | — | The stream resolver selected a listed class or a proxy implementing a listed interface. The event identifies the resolution operation. |
| `java8_deserialization_hessian_type`, `java11_deserialization_hessian_type`, `java17_deserialization_hessian_type` | — | A built-in Hessian decoder selects a class covered by the allocation policy for reflection or Unsafe allocation. |
| `java8_deserialization_protocol_class`, `java11_deserialization_protocol_class`, `java17_deserialization_protocol_class` | — | The constructor selected for an OpenWire exception belongs to a class outside the Throwable hierarchy. |
| `deserialization_semantic_decision` | Optional semantic decision model evaluated suspicious deserialization context via the daemon broker. | — |
| `java8_directory_userinput`, `java11_directory_userinput`, `java17_directory_userinput` | A request-selected protected directory or walk reaches a listing operation. | — |
| `java8_el_runtime_execution`, `java11_el_runtime_execution`, `java17_el_runtime_execution` | An expression at the Unified EL evaluation boundary contains runtime execution syntax. | — |
| `expression_semantic_decision` | Optional semantic decision model evaluated suspicious expression or script evaluation context via the daemon broker. | — |
| `fileUpload_java_archive` | The application declares deployment authorization and the request supplies an archive. Deployment-context metadata alone requires explicit policy. | — |
| `fileUpload_multipart_exe` | A submitted filename suggests executable, script or active web content. Its suffix alone does not establish execution. | — |
| `fileUpload_multipart_expression` | An upload filename contains expression-language indicators. | — |
| `fileUpload_multipart_html` | A submitted filename suggests executable, script or active web content. Its suffix alone does not establish execution. | — |
| `fileUpload_multipart_script` | A submitted filename suggests executable, script or active web content. Its suffix alone does not establish execution. | — |
| `fileUpload_path_traversal` | The submitted filename contains path-escape indicators. | — |
| `fileUpload_semantic_decision` | Optional semantic decision model evaluated suspicious file upload context via the daemon broker. | — |
| `java8_file_generated_plot_script_command`, `java11_file_generated_plot_script_command`, `java17_file_generated_plot_script_command` | A directive in plot syntax reaches the output stream opened for that plot file. The event records a write attempt. | — |
| `java8_file_script_write`, `java11_file_script_write`, `java17_file_script_write` | A file write selects a target with a script or executable suffix. This is a file-type indicator. | Maven repository layout and TeamCity plugin startup provide product-specific exclusions to the general file rule. |
| `java8_file_sensitive_read`, `java11_file_sensitive_read`, `java17_file_sensitive_read` | A host file open selects a protected location. Request and resolved-path evidence depend on the branch. | — |
| `java8_jaas_jndi_remote_provider`, `java11_jaas_jndi_remote_provider`, `java17_jaas_jndi_remote_provider` | The JDK JNDI login module performs a lookup for which the naming router selects a listed URL scheme. | — |
| `java8_java_compile_runtime_execution`, `java11_java_compile_runtime_execution`, `java17_java_compile_runtime_execution` | Source at Java compilation contains runtime execution primitives. | — |
| `java8_jdbc_derby_code_loading`, `java11_jdbc_derby_code_loading`, `java17_jdbc_derby_code_loading` | — | The Derby connection URL enables driver-specific Java code loading. |
| `java8_jdbc_h2_code_execution`, `java11_jdbc_h2_code_execution`, `java17_jdbc_h2_code_execution` | — | H2 connection options have driver-specific execution semantics. |
| `java8_jdbc_mysql_deserialization`, `java11_jdbc_mysql_deserialization`, `java17_jdbc_mysql_deserialization` | — | MySQL driver properties determine the meaning of the JDBC options. |
| `java8_jexl_runtime_execution`, `java11_jexl_runtime_execution`, `java17_jexl_runtime_execution` | Runtime execution syntax is observed at expression evaluation. The Commons JEXL hook supplies this signal across applications using the library. | — |
| `java8_jmx_remote_config_source`, `java11_jmx_remote_config_source`, `java17_jmx_remote_config_source` | A resolved JMX operation receives a complete location expression with configuration indicators. The argument alone does not establish a fetch. | The classifier also recognizes broker configuration and XBean or Spring location syntax in the dispatched argument. |
| `java8_jmx_script_file_write`, `java11_jmx_script_file_write`, `java17_jmx_script_file_write` | A synchronous MBean argument names the same script destination that the JDK opens for writing. The event records a write-open attempt. | — |
| `java8_jndi_remote_lookup`, `java11_jndi_remote_lookup`, `java17_jndi_remote_lookup` | A lookup uses a URL scheme listed by the naming policy. Runtime events identify scheme selection or direct URL-provider lookup. | — |
| `jndi_semantic_decision` | Optional semantic decision model evaluated suspicious JNDI lookup context via the daemon broker. | — |
| `readFile_semantic_decision` | Optional semantic decision model evaluated suspicious file read context via the daemon broker. | — |
| `java8_request_debug_process_launch`, `java11_request_debug_process_launch`, `java17_request_debug_process_launch` | Debug-route and executable-parameter conventions are request indicators. Process launch is unconfirmed. | — |
| `java8_request_default_credential`, `java11_request_default_credential`, `java17_request_default_credential` | — | Known administrative credentials, encryption keys or signing secrets depend on the product and credential format. |
| `java8_request_default_crypto_cookie`, `java11_request_default_crypto_cookie`, `java17_request_default_crypto_cookie` | — | Shiro's rememberMe representation and a known encryption key are required. |
| `java8_request_default_jwt_secret`, `java11_request_default_jwt_secret`, `java17_request_default_jwt_secret` | — | The submitted JWT is checked against the known HugeGraph default signing secret. |
| `java8_request_dynamic_script_config`, `java11_request_dynamic_script_config`, `java17_request_dynamic_script_config` | — | Application configuration fields select executable scripts or enable a template loader. |
| `java8_request_empty_credential_bypass`, `java11_request_empty_credential_bypass`, `java17_request_empty_credential_bypass` | — | The meaning of a bypass flag or setup-state field depends on the application's access-control contract. |
| `java8_request_expression_header`, `java11_request_expression_header`, `java17_request_expression_header` | An HTTP field or path contains expression or template syntax. These are input indicators. | — |
| `java8_request_expression_parameter`, `java11_request_expression_parameter`, `java17_request_expression_parameter` | An HTTP field or path contains expression or template syntax. These are input indicators. | — |
| `java8_request_expression_parameter_name`, `java11_request_expression_parameter_name`, `java17_request_expression_parameter_name` | An HTTP field or path contains expression or template syntax. These are input indicators. | — |
| `java8_request_expression_path`, `java11_request_expression_path`, `java17_request_expression_path` | An HTTP field or path contains expression or template syntax. These are input indicators. | — |
| `java8_request_forged_include_attribute`, `java11_request_forged_include_attribute`, `java17_request_forged_include_attribute` | Servlet include attributes and the request path indicate an internal include. | Liferay portal dispatch supplies a product-specific normal-include exclusion. |
| `java8_request_internal_forward`, `java11_request_internal_forward`, `java17_request_internal_forward` | A forwarding parameter names a sensitive route. Dispatch is inferred from request conventions. | — |
| `java8_request_internal_identity`, `java11_request_internal_identity`, `java17_request_internal_identity` | — | Nacos's internal user-agent convention and maintenance routes determine the judgment. |
| `java8_request_java_bean_pollution`, `java11_request_java_bean_pollution`, `java17_request_java_bean_pollution` | A request binding name refers to Java class-loader metadata. | — |
| `java8_request_jndi_lookup`, `java11_request_jndi_lookup`, `java17_request_jndi_lookup` | Request text contains naming-lookup or XML entity syntax. Transport opening is unconfirmed. | — |
| `java8_request_json_patch_expression`, `java11_request_json_patch_expression`, `java17_request_json_patch_expression` | A JSON Patch path contains an expression indicator. | — |
| `java8_request_jwt_verification_failure`, `java11_request_jwt_verification_failure`, `java17_request_jwt_verification_failure` | — | The DataEase filter continues after catching a signature or algorithm rejection for its selected credential. |
| `java8_request_message_selector_expression`, `java11_request_message_selector_expression`, `java17_request_message_selector_expression` | A message-selector field contains runtime expression syntax. | — |
| `java8_request_ogc_filter_sql_injection`, `java11_request_ogc_filter_sql_injection`, `java17_request_ogc_filter_sql_injection` | An OGC service or route and a filter parameter contain SQL-control indicators. JDBC execution is unconfirmed. | — |
| `java8_request_path_confusion`, `java11_request_path_confusion`, `java17_request_path_confusion` | Normalization changes path structure or reveals control characters in a sensitive route. | The backports have a TeamCity-specific normal-path exclusion. |
| `java8_request_plot_command_injection`, `java11_request_plot_command_injection`, `java17_request_plot_command_injection` | A plotting parameter contains a plot-interpreter command directive. | — |
| `java8_request_remote_content_stream`, `java11_request_remote_content_stream`, `java17_request_remote_content_stream` | — | The meaning of stream, import or repository configuration fields depends on the application contract. |
| `java8_request_remote_import_script_write`, `java11_request_remote_import_script_write`, `java17_request_remote_import_script_write` | — | The meaning of stream, import or repository configuration fields depends on the application contract. |
| `java8_request_remote_job_submission`, `java11_request_remote_job_submission`, `java17_request_remote_job_submission` | — | Spark and YARN check the configured servlet role after job creation or submission has been prepared. |
| `java8_request_repository_webroot_write`, `java11_request_repository_webroot_write`, `java17_request_repository_webroot_write` | — | The meaning of stream, import or repository configuration fields depends on the application contract. |
| `java8_request_scheduler_shell_job`, `java11_request_scheduler_shell_job`, `java17_request_scheduler_shell_job` | — | Scheduler request fields select a shell-backed job type and supply its source. |
| `request_semantic_decision` | Optional semantic decision model evaluated suspicious HTTP request context via the daemon broker. | — |
| `java8_request_serialized_client_state`, `java11_request_serialized_client_state`, `java17_request_serialized_client_state` | Client state in a request contains a Java object stream. | — |
| `java8_request_server_side_script_put`, `java11_request_server_side_script_put`, `java17_request_server_side_script_put` | An HTTP PUT selects a script-like destination. | — |
| `java8_request_session_file_deserialization`, `java11_request_session_file_deserialization`, `java17_request_session_file_deserialization` | — | The file-backed servlet session use case interprets a filesystem-shaped JSESSIONID. The cookie alone does not prove deserialization. |
| `java8_request_setup_state_reset`, `java11_request_setup_state_reset`, `java17_request_setup_state_reset` | — | The meaning of a bypass flag or setup-state field depends on the application's access-control contract. |
| `java8_request_template_loader_enable`, `java11_request_template_loader_enable`, `java17_request_template_loader_enable` | — | Application configuration fields select executable scripts or enable a template loader. |
| `java8_request_template_parameter`, `java11_request_template_parameter`, `java17_request_template_parameter` | An HTTP field or path contains expression or template syntax. These are input indicators. | — |
| `java8_request_template_source`, `java11_request_template_source`, `java17_request_template_source` | A template or preview parameter selects a remote source. This branch uses route and parameter conventions. | — |
| `java8_request_typed_parameter_deserialization`, `java11_request_typed_parameter_deserialization`, `java17_request_typed_parameter_deserialization` | — | Typed binding syntax and known classes or gadget families determine the match. |
| `java8_request_typed_payload_deserialization`, `java11_request_typed_payload_deserialization`, `java17_request_typed_payload_deserialization` | — | The typed request payload matches known class names or implementation-specific triggers. |
| `java8_request_upload_filename_override`, `java11_request_upload_filename_override`, `java17_request_upload_filename_override` | — | Upload-binding field conventions determine whether a filename can be overridden. |
| `java8_request_xml_polymorphic_gadget`, `java11_request_xml_polymorphic_gadget`, `java17_request_xml_polymorphic_gadget` | — | Typed binding syntax and known classes or gadget families determine the match. |
| `java8_request_xxe_payload`, `java11_request_xxe_payload`, `java17_request_xxe_payload` | Request text contains naming-lookup or XML entity syntax. Transport opening is unconfirmed. | — |
| `java8_script_engine_runtime_execution`, `java11_script_engine_runtime_execution`, `java17_script_engine_runtime_execution` | Script text at an evaluation API contains runtime execution primitives. | — |
| `java8_sql_derby_code_execution`, `java11_sql_derby_code_execution`, `java17_sql_derby_code_execution` | — | Execution or deserialization depends on the selected database driver's options or SQL extensions. |
| `java8_sql_h2_code_execution`, `java11_sql_h2_code_execution`, `java17_sql_h2_code_execution` | — | Execution or deserialization depends on the selected database driver's options or SQL extensions. |
| `java8_sql_identifier_injection`, `java11_sql_identifier_injection`, `java17_sql_identifier_injection` | An identifier argument contains SQL control syntax. | The MyBatis branch requires mapper substitution provenance at JDBC handoff. |
| `sql_semantic_decision` | Optional semantic decision model evaluated suspicious SQL statement context via the daemon broker. | — |
| `java8_sql_statement_injection`, `java11_sql_statement_injection`, `java17_sql_statement_injection` | SQL control syntax is assessed at a database statement boundary. | — |
| `java8_ssrf_cloud_metadata`, `java11_ssrf_cloud_metadata`, `java17_ssrf_cloud_metadata` | — | The outbound destination matches known provider metadata endpoints. |
| `java8_ssrf_common`, `java11_ssrf_common`, `java17_ssrf_common` | Outbound connection targets a known callback collection domain. | — |
| `java8_ssrf_loopback_admin`, `java11_ssrf_loopback_admin`, `java17_ssrf_loopback_admin` | An outbound destination matches a loopback administrative-location policy. | — |
| `java8_ssrf_obfuscate`, `java11_ssrf_obfuscate`, `java17_ssrf_obfuscate` | Outbound connection host uses an obfuscated representation. | — |
| `java8_ssrf_protocol`, `java11_ssrf_protocol`, `java17_ssrf_protocol` | Outbound connection selects a dangerous non-HTTP protocol scheme. | — |
| `java8_ssrf_request_parameter_url`, `java11_ssrf_request_parameter_url`, `java17_ssrf_request_parameter_url` | The outbound URL is correlated with a supplied request value. | — |
| `ssrf_semantic_decision` | Optional semantic decision model evaluated suspicious outbound network destination context via the daemon broker. | — |
| `java8_writeFile_generated_script`, `java11_writeFile_generated_script`, `java17_writeFile_generated_script` | A request-controlled generated script file write contains an interpreter execution primitive. | — |
| `writeFile_semantic_decision` | Optional semantic decision model evaluated suspicious file write context via the daemon broker. | — |
| `java8_xml_decoder_runtime_execution`, `java11_xml_decoder_runtime_execution`, `java17_xml_decoder_runtime_execution` | JavaBeans XML decoding is correlated with a runtime or script-file operation. | — |
| `java8_xml_decoder_script_file_write`, `java11_xml_decoder_script_file_write`, `java17_xml_decoder_script_file_write` | JavaBeans XML decoding is correlated with a runtime or script-file operation. | — |
| `java8_xpath_runtime`, `java11_xpath_runtime`, `java17_xpath_runtime` | Runtime execution primitives occur in an XPath expression. | — |
| `java8_xxe_external_entity_protocol`, `java11_xxe_external_entity_protocol`, `java17_xxe_external_entity_protocol` | The XML parser opens an external entity transport after resolver and input selection. | — |
| `xxe_semantic_decision` | Optional semantic decision model evaluated suspicious XML entity resolution context via the daemon broker. | — |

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
- `java17_request_internal_forward`
- `java17_request_jwt_verification_failure`
- `java17_request_ogc_filter_sql_injection`
- `java17_request_path_confusion`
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
- `java8_request_forged_include_attribute`
- `java8_request_internal_identity`
- `java8_request_path_confusion`
- `java8_request_remote_job_submission`
- `java8_request_session_file_deserialization`
- `java8_request_template_source`
- `java8_request_typed_payload_deserialization`
- `java8_script_engine_runtime_execution`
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
- `request_default_credential`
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
- `fileUpload_multipart_html`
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


# Rule cases

> **Generated** by `java-agent/scripts/gen-rule-cases.py` from `java-agent/rules/cases/*.toml`; do not edit.
> `--check` fails `scripts/check-docs.py` when this file is stale.

Each case is one input, the path that carries it into the agent, and what each engine does with it
today: the primary agent (JDK 21 and 25) and the backport agents (Java 8, 11 and 17). The
`rule-cases` probe runs every case on every agent line and fails when an engine does something
else. How to run and add cases: [probes/common/rule_cases.py](../probes/common/rule_cases.py).

Effects: **block** the agent stopped the operation and its event says block; **log** an event
names the rule and the operation ran; **none** no event and the operation ran; **unreachable**
this path cannot reach a rule for this input on that engine.

## Case files

One file per rule id. Effects count the file's attack cases; rules are the ids those cases name.

| Case file | Attack | Benign | Primary effects | Primary rules | Backport effects | Backport rules |
|---|---:|---:|---|---|---|---|
| [archive_traversal](../rules/cases/archive_traversal.toml) | 4 | 1 | block 3, log 1 | `archive_traversal` | block 3, log 1 | `archive_entry_traversal_write` |
| [base64_avx512_tail_underflow](../rules/cases/base64_avx512_tail_underflow.toml) | 3 | 1 | block 3 | `base64_avx512_tail_underflow` | block 3 | `base64_avx512_tail_underflow` |
| [classloader_remote](../rules/cases/classloader_remote.toml) | 4 | 1 | block 3, log 1 | `classloader_remote` | block 3, log 1 | `classloader_remote_codebase` |
| [command_common](../rules/cases/command_common.toml) | 6 | 2 | block 6 | `command_common` | block 6 | `command_execution_exploit_primitive` |
| [command_dnslog](../rules/cases/command_dnslog.toml) | 2 | 1 | block 2 | `command_dnslog` | block 2 | `command_dnslog` |
| [command_error](../rules/cases/command_error.toml) | 2 | 1 | block 2 | `command_error` | block 2 | `command_error` |
| [command_userinput](../rules/cases/command_userinput.toml) | 9 | 2 | block 7, none 2 | `command_userinput` | block 7, none 2 | `command_execution_shell_meta` |
| [deleteFile_userinput](../rules/cases/deleteFile_userinput.toml) | 3 | 1 | block 2, none 1 | `deleteFile_userinput` | block 2, none 1 | `deleteFile_userinput` |
| [deserialization_blacklist](../rules/cases/deserialization_blacklist.toml) | 6 | 1 | block 5, none 1 | `deserialization_blacklist` | block 5, none 1 | `deserialization_gadget_class` |
| [deserialization_gadget](../rules/cases/deserialization_gadget.toml) | 2 | 1 | block 2 | `deserialization_gadget` | block 2 | `deserialization_gadget_class` |
| [deserialization_rmi_registry_bind](../rules/cases/deserialization_rmi_registry_bind.toml) | 0 | 1 | - | - | - | - |
| [deserialization_rmi_transport](../rules/cases/deserialization_rmi_transport.toml) | 0 | 1 | - | - | - | - |
| [directory_userinput](../rules/cases/directory_userinput.toml) | 5 | 1 | block 3, none 2 | `directory_userinput` | block 3, none 2 | `directory_userinput` |
| [file_generated_plot_script_command](../rules/cases/file_generated_plot_script_command.toml) | 2 | 1 | block 2 | `writeFile_generated_script` | block 2 | `file_generated_plot_script_command` |
| [fileUpload_webdav](../rules/cases/fileUpload_webdav.toml) | 1 | 1 | block 1 | `fileUpload_webdav` | block 1 | `file_script_write` |
| [java_compile_runtime](../rules/cases/java_compile_runtime.toml) | 8 | 1 | block 5, log 3 | `java_compile_runtime` | block 5, log 3 | `java_compile_runtime_execution` |
| [jdbc_derby_code_loading](../rules/cases/jdbc_derby_code_loading.toml) | 2 | 1 | block 2 | `jdbc_derby_code_loading` | block 2 | `jdbc_derby_code_loading` |
| [jdbc_h2_init](../rules/cases/jdbc_h2_init.toml) | 4 | 1 | block 3, log 1 | `jdbc_h2_init` | block 3, log 1 | `jdbc_h2_code_execution` |
| [jdbc_mysql_deserialization](../rules/cases/jdbc_mysql_deserialization.toml) | 5 | 1 | block 4, log 1 | `jdbc_mysql_deserialization` | block 4, log 1 | `jdbc_mysql_deserialization` |
| [jmx_file_write](../rules/cases/jmx_file_write.toml) | 1 | 1 | block 1 | `jmx_file_write` | block 1 | `jmx_script_file_write` |
| [jmx_remote_config](../rules/cases/jmx_remote_config.toml) | 1 | 1 | block 1 | `jmx_remote_config` | block 1 | `jmx_remote_config_source` |
| [jndi_disable_all](../rules/cases/jndi_disable_all.toml) | 5 | 1 | block 5 | `jndi_disable_all` | block 5 | `jndi_remote_lookup` |
| [jndi_jaas_config](../rules/cases/jndi_jaas_config.toml) | 1 | 2 | block 1 | `jndi_jaas_config` | block 1 | `jaas_jndi_remote_provider` |
| [link_webshell](../rules/cases/link_webshell.toml) | 2 | 1 | block 2 | `link_webshell` | block 2 | `file_script_write` |
| [readFile_unwanted](../rules/cases/readFile_unwanted.toml) | 5 | 1 | block 4, log 1 | `readFile_unwanted` | block 4, log 1 | `file_sensitive_read` |
| [readFile_userinput](../rules/cases/readFile_userinput.toml) | 3 | 2 | block 3 | `readFile_userinput` | block 3 | `file_sensitive_read` |
| [readFile_userinput_http](../rules/cases/readFile_userinput_http.toml) | 0 | 1 | - | - | - | - |
| [readFile_userinput_unwanted](../rules/cases/readFile_userinput_unwanted.toml) | 0 | 1 | - | - | - | - |
| [rename_webshell](../rules/cases/rename_webshell.toml) | 2 | 1 | block 2 | `rename_webshell` | block 2 | `file_script_write` |
| [request_debug_process_launch](../rules/cases/request_debug_process_launch.toml) | 2 | 1 | block 2 | `request_debug_process_launch` | block 2 | `request_debug_process_launch` |
| [request_default_credential](../rules/cases/request_default_credential.toml) | 2 | 1 | log 2 | `request_default_credential` | log 2 | `request_default_credential` |
| [request_default_crypto_cookie](../rules/cases/request_default_crypto_cookie.toml) | 1 | 1 | block 1 | `request_default_crypto_cookie` | block 1 | `request_default_crypto_cookie` |
| [request_default_jwt_secret](../rules/cases/request_default_jwt_secret.toml) | 1 | 1 | block 1 | `request_default_jwt_secret` | block 1 | `request_default_jwt_secret` |
| [request_dynamic_script_config](../rules/cases/request_dynamic_script_config.toml) | 2 | 1 | block 2 | `request_dynamic_script_config` | block 2 | `request_dynamic_script_config` |
| [request_empty_credential_bypass](../rules/cases/request_empty_credential_bypass.toml) | 1 | 1 | block 1 | `request_empty_credential_bypass` | block 1 | `request_empty_credential_bypass` |
| [request_expression_header](../rules/cases/request_expression_header.toml) | 1 | 1 | block 1 | `request_expression_header` | block 1 | `request_expression_header` |
| [request_expression_parameter](../rules/cases/request_expression_parameter.toml) | 3 | 2 | block 3 | `request_expression_parameter` | block 3 | `request_expression_parameter` |
| [request_expression_parameter_name](../rules/cases/request_expression_parameter_name.toml) | 1 | 1 | block 1 | `request_expression_parameter_name` | block 1 | `request_expression_parameter_name` |
| [request_expression_path](../rules/cases/request_expression_path.toml) | 1 | 1 | block 1 | `request_expression_path` | block 1 | `request_expression_path` |
| [request_forged_include_attribute](../rules/cases/request_forged_include_attribute.toml) | 1 | 1 | block 1 | `request_forged_include_attribute` | block 1 | `request_forged_include_attribute` |
| [request_internal_forward](../rules/cases/request_internal_forward.toml) | 1 | 1 | block 1 | `request_internal_forward` | block 1 | `request_internal_forward` |
| [request_internal_identity](../rules/cases/request_internal_identity.toml) | 1 | 1 | block 1 | `request_internal_identity` | block 1 | `request_internal_identity` |
| [request_internal_resource](../rules/cases/request_internal_resource.toml) | 2 | 1 | block 2 | `request_internal_resource` | block 2 | `request_path_confusion` |
| [request_java_bean_pollution](../rules/cases/request_java_bean_pollution.toml) | 1 | 1 | block 1 | `request_java_bean_pollution` | block 1 | `request_java_bean_pollution` |
| [request_jndi_lookup](../rules/cases/request_jndi_lookup.toml) | 2 | 1 | block 2 | `request_jndi_lookup` | block 2 | `request_jndi_lookup` |
| [request_json_patch_expression](../rules/cases/request_json_patch_expression.toml) | 4 | 2 | block 3, none 1 | `request_json_patch_expression` | block 3, none 1 | `request_json_patch_expression` |
| [request_message_selector_expression](../rules/cases/request_message_selector_expression.toml) | 2 | 1 | block 2 | `request_message_selector_expression` | block 2 | `request_message_selector_expression` |
| [request_ogc_filter_sql_injection](../rules/cases/request_ogc_filter_sql_injection.toml) | 1 | 1 | block 1 | `request_ogc_filter_sql_injection` | block 1 | `request_ogc_filter_sql_injection` |
| [request_path_confusion](../rules/cases/request_path_confusion.toml) | 2 | 2 | block 2 | `request_path_confusion` | block 2 | `request_path_confusion` |
| [request_plot_command_injection](../rules/cases/request_plot_command_injection.toml) | 1 | 1 | block 1 | `request_plot_command_injection` | block 1 | `request_plot_command_injection` |
| [request_remote_content_stream](../rules/cases/request_remote_content_stream.toml) | 1 | 1 | block 1 | `request_remote_content_stream` | block 1 | `request_remote_content_stream` |
| [request_remote_import_script_write](../rules/cases/request_remote_import_script_write.toml) | 1 | 1 | block 1 | `request_remote_import_script_write` | block 1 | `request_remote_import_script_write` |
| [request_repository_webroot_write](../rules/cases/request_repository_webroot_write.toml) | 1 | 1 | block 1 | `request_repository_webroot_write` | block 1 | `request_repository_webroot_write` |
| [request_scheduler_shell_job](../rules/cases/request_scheduler_shell_job.toml) | 2 | 1 | block 2 | `request_scheduler_shell_job` | block 2 | `request_scheduler_shell_job` |
| [request_serialized_client_state](../rules/cases/request_serialized_client_state.toml) | 1 | 1 | block 1 | `request_serialized_client_state` | block 1 | `request_serialized_client_state` |
| [request_server_side_script_put](../rules/cases/request_server_side_script_put.toml) | 1 | 1 | block 1 | `request_server_side_script_put` | block 1 | `request_server_side_script_put` |
| [request_session_file_deserialization](../rules/cases/request_session_file_deserialization.toml) | 1 | 1 | block 1 | `deserialization_session_file` | block 1 | `request_session_file_deserialization` |
| [request_setup_state_reset](../rules/cases/request_setup_state_reset.toml) | 1 | 1 | block 1 | `request_setup_state_reset` | block 1 | `request_setup_state_reset` |
| [request_template_loader_enable](../rules/cases/request_template_loader_enable.toml) | 2 | 1 | block 2 | `request_template_loader_enable` | block 2 | `request_template_loader_enable` |
| [request_template_parameter](../rules/cases/request_template_parameter.toml) | 2 | 1 | block 2 | `request_template_parameter` | block 2 | `request_template_parameter` |
| [request_template_source](../rules/cases/request_template_source.toml) | 2 | 1 | block 2 | `request_template_source` | block 2 | `request_template_source` |
| [request_typed_parameter_deserialization](../rules/cases/request_typed_parameter_deserialization.toml) | 1 | 1 | block 1 | `request_typed_parameter_deserialization` | block 1 | `request_typed_parameter_deserialization` |
| [request_typed_payload_deserialization](../rules/cases/request_typed_payload_deserialization.toml) | 2 | 1 | block 2 | `request_typed_payload_deserialization` | block 2 | `request_typed_payload_deserialization` |
| [request_upload_filename_override](../rules/cases/request_upload_filename_override.toml) | 1 | 1 | block 1 | `request_upload_filename_override` | block 1 | `request_upload_filename_override` |
| [request_xml_polymorphic_gadget](../rules/cases/request_xml_polymorphic_gadget.toml) | 2 | 2 | block 2 | `request_xml_polymorphic_gadget` | block 2 | `request_xml_polymorphic_gadget` |
| [request_xxe_payload](../rules/cases/request_xxe_payload.toml) | 2 | 1 | block 2 | `request_xxe_payload` | block 2 | `request_xxe_payload` |
| [sql_derby_code_execution](../rules/cases/sql_derby_code_execution.toml) | 2 | 1 | block 2 | `sql_derby_code_execution` | block 2 | `sql_derby_code_execution` |
| [sql_h2_code_execution](../rules/cases/sql_h2_code_execution.toml) | 2 | 1 | block 2 | `sql_h2_code_execution` | block 2 | `sql_h2_code_execution` |
| [sql_policy](../rules/cases/sql_policy.toml) | 3 | 1 | block 2, log 1 | `sql_policy` | block 2, log 1 | `sql_statement_injection` |
| [sql_userinput](../rules/cases/sql_userinput.toml) | 2 | 1 | block 2 | `sql_userinput`, `sql_policy` | block 2 | `sql_statement_injection` |
| [ssrf_aws](../rules/cases/ssrf_aws.toml) | 4 | 1 | block 3, log 1 | `ssrf_aws` | block 3, log 1 | `ssrf_cloud_metadata` |
| [ssrf_common](../rules/cases/ssrf_common.toml) | 2 | 1 | block 2 | `ssrf_common` | block 2 | `ssrf_common` |
| [ssrf_obfuscate](../rules/cases/ssrf_obfuscate.toml) | 2 | 1 | block 1, log 1 | `ssrf_obfuscate` | block 1, log 1 | `ssrf_obfuscate` |
| [ssrf_protocol](../rules/cases/ssrf_protocol.toml) | 2 | 1 | block 1, log 1 | `ssrf_protocol` | block 1, log 1 | `ssrf_protocol` |
| [ssrf_userinput](../rules/cases/ssrf_userinput.toml) | 4 | 2 | block 4 | `ssrf_userinput` | block 4 | `ssrf_loopback_admin`, `ssrf_request_parameter_url` |
| [webshell_file_put_contents](../rules/cases/webshell_file_put_contents.toml) | 1 | 1 | block 1 | `webshell_file_put_contents` | block 1 | `file_script_write` |
| [webshell_ld_preload](../rules/cases/webshell_ld_preload.toml) | 1 | 1 | block 1 | `webshell_ld_preload` | block 1 | `command_execution_exploit_primitive` |
| [writeFile_generated_script](../rules/cases/writeFile_generated_script.toml) | 3 | 1 | block 2, none 1 | `writeFile_generated_script` | block 2, none 1 | `writeFile_generated_script` |
| [writeFile_reflect](../rules/cases/writeFile_reflect.toml) | 2 | 1 | block 2 | `writeFile_reflect` | block 2 | `file_script_write` |
| [writeFile_script](../rules/cases/writeFile_script.toml) | 8 | 1 | block 5, log 3 | `writeFile_script` | block 5, log 3 | `file_script_write` |
| [xml_decoder_runtime](../rules/cases/xml_decoder_runtime.toml) | 13 | 5 | block 9, log 4 | `xml_decoder_runtime` | block 9, log 4 | `xml_decoder_runtime_execution` |
| [xml_decoder_webshell](../rules/cases/xml_decoder_webshell.toml) | 7 | 2 | block 5, log 2 | `xml_decoder_webshell`, `writeFile_script` | block 5, log 2 | `xml_decoder_script_file_write`, `file_script_write` |
| [xpath_runtime](../rules/cases/xpath_runtime.toml) | 2 | 1 | block 2 | `xpath_runtime` | block 2 | `xpath_runtime` |
| [xxe_file](../rules/cases/xxe_file.toml) | 4 | 1 | block 3, log 1 | `xxe_protocol`, `xxe_file` | block 3, log 1 | `xxe_external_entity_protocol`, `file_sensitive_read` |
| [xxe_protocol](../rules/cases/xxe_protocol.toml) | 4 | 1 | block 1, log 3 | `xxe_protocol` | block 1, log 3 | `xxe_external_entity_protocol` |

## Primary rule ids

Each id that some case names on this engine: the attack cases that name it, the benign cases in the same files, and the effects those attack cases declare.

| Rule id | Attack cases | Benign cases | Declared effects | Case files |
|---|---:|---:|---|---|
| `archive_traversal` | 4 | 1 | block 3, log 1 | [archive_traversal](../rules/cases/archive_traversal.toml) |
| `base64_avx512_tail_underflow` | 3 | 1 | block 3 | [base64_avx512_tail_underflow](../rules/cases/base64_avx512_tail_underflow.toml) |
| `classloader_remote` | 4 | 1 | block 3, log 1 | [classloader_remote](../rules/cases/classloader_remote.toml) |
| `command_common` | 6 | 2 | block 6 | [command_common](../rules/cases/command_common.toml) |
| `command_dnslog` | 2 | 1 | block 2 | [command_dnslog](../rules/cases/command_dnslog.toml) |
| `command_error` | 2 | 1 | block 2 | [command_error](../rules/cases/command_error.toml) |
| `command_userinput` | 7 | 2 | block 7 | [command_userinput](../rules/cases/command_userinput.toml) |
| `deleteFile_userinput` | 2 | 1 | block 2 | [deleteFile_userinput](../rules/cases/deleteFile_userinput.toml) |
| `deserialization_blacklist` | 5 | 1 | block 5 | [deserialization_blacklist](../rules/cases/deserialization_blacklist.toml) |
| `deserialization_gadget` | 2 | 1 | block 2 | [deserialization_gadget](../rules/cases/deserialization_gadget.toml) |
| `deserialization_session_file` | 1 | 1 | block 1 | [request_session_file_deserialization](../rules/cases/request_session_file_deserialization.toml) |
| `directory_userinput` | 3 | 1 | block 3 | [directory_userinput](../rules/cases/directory_userinput.toml) |
| `fileUpload_webdav` | 1 | 1 | block 1 | [fileUpload_webdav](../rules/cases/fileUpload_webdav.toml) |
| `java_compile_runtime` | 8 | 1 | block 5, log 3 | [java_compile_runtime](../rules/cases/java_compile_runtime.toml) |
| `jdbc_derby_code_loading` | 2 | 1 | block 2 | [jdbc_derby_code_loading](../rules/cases/jdbc_derby_code_loading.toml) |
| `jdbc_h2_init` | 4 | 1 | block 3, log 1 | [jdbc_h2_init](../rules/cases/jdbc_h2_init.toml) |
| `jdbc_mysql_deserialization` | 5 | 1 | block 4, log 1 | [jdbc_mysql_deserialization](../rules/cases/jdbc_mysql_deserialization.toml) |
| `jmx_file_write` | 1 | 1 | block 1 | [jmx_file_write](../rules/cases/jmx_file_write.toml) |
| `jmx_remote_config` | 1 | 1 | block 1 | [jmx_remote_config](../rules/cases/jmx_remote_config.toml) |
| `jndi_disable_all` | 5 | 1 | block 5 | [jndi_disable_all](../rules/cases/jndi_disable_all.toml) |
| `jndi_jaas_config` | 1 | 2 | block 1 | [jndi_jaas_config](../rules/cases/jndi_jaas_config.toml) |
| `link_webshell` | 2 | 1 | block 2 | [link_webshell](../rules/cases/link_webshell.toml) |
| `readFile_unwanted` | 5 | 1 | block 4, log 1 | [readFile_unwanted](../rules/cases/readFile_unwanted.toml) |
| `readFile_userinput` | 3 | 2 | block 3 | [readFile_userinput](../rules/cases/readFile_userinput.toml) |
| `rename_webshell` | 2 | 1 | block 2 | [rename_webshell](../rules/cases/rename_webshell.toml) |
| `request_debug_process_launch` | 2 | 1 | block 2 | [request_debug_process_launch](../rules/cases/request_debug_process_launch.toml) |
| `request_default_credential` | 2 | 1 | log 2 | [request_default_credential](../rules/cases/request_default_credential.toml) |
| `request_default_crypto_cookie` | 1 | 1 | block 1 | [request_default_crypto_cookie](../rules/cases/request_default_crypto_cookie.toml) |
| `request_default_jwt_secret` | 1 | 1 | block 1 | [request_default_jwt_secret](../rules/cases/request_default_jwt_secret.toml) |
| `request_dynamic_script_config` | 2 | 1 | block 2 | [request_dynamic_script_config](../rules/cases/request_dynamic_script_config.toml) |
| `request_empty_credential_bypass` | 1 | 1 | block 1 | [request_empty_credential_bypass](../rules/cases/request_empty_credential_bypass.toml) |
| `request_expression_header` | 1 | 1 | block 1 | [request_expression_header](../rules/cases/request_expression_header.toml) |
| `request_expression_parameter` | 3 | 2 | block 3 | [request_expression_parameter](../rules/cases/request_expression_parameter.toml) |
| `request_expression_parameter_name` | 1 | 1 | block 1 | [request_expression_parameter_name](../rules/cases/request_expression_parameter_name.toml) |
| `request_expression_path` | 1 | 1 | block 1 | [request_expression_path](../rules/cases/request_expression_path.toml) |
| `request_forged_include_attribute` | 1 | 1 | block 1 | [request_forged_include_attribute](../rules/cases/request_forged_include_attribute.toml) |
| `request_internal_forward` | 1 | 1 | block 1 | [request_internal_forward](../rules/cases/request_internal_forward.toml) |
| `request_internal_identity` | 1 | 1 | block 1 | [request_internal_identity](../rules/cases/request_internal_identity.toml) |
| `request_internal_resource` | 2 | 1 | block 2 | [request_internal_resource](../rules/cases/request_internal_resource.toml) |
| `request_java_bean_pollution` | 1 | 1 | block 1 | [request_java_bean_pollution](../rules/cases/request_java_bean_pollution.toml) |
| `request_jndi_lookup` | 2 | 1 | block 2 | [request_jndi_lookup](../rules/cases/request_jndi_lookup.toml) |
| `request_json_patch_expression` | 3 | 2 | block 3 | [request_json_patch_expression](../rules/cases/request_json_patch_expression.toml) |
| `request_message_selector_expression` | 2 | 1 | block 2 | [request_message_selector_expression](../rules/cases/request_message_selector_expression.toml) |
| `request_ogc_filter_sql_injection` | 1 | 1 | block 1 | [request_ogc_filter_sql_injection](../rules/cases/request_ogc_filter_sql_injection.toml) |
| `request_path_confusion` | 2 | 2 | block 2 | [request_path_confusion](../rules/cases/request_path_confusion.toml) |
| `request_plot_command_injection` | 1 | 1 | block 1 | [request_plot_command_injection](../rules/cases/request_plot_command_injection.toml) |
| `request_remote_content_stream` | 1 | 1 | block 1 | [request_remote_content_stream](../rules/cases/request_remote_content_stream.toml) |
| `request_remote_import_script_write` | 1 | 1 | block 1 | [request_remote_import_script_write](../rules/cases/request_remote_import_script_write.toml) |
| `request_repository_webroot_write` | 1 | 1 | block 1 | [request_repository_webroot_write](../rules/cases/request_repository_webroot_write.toml) |
| `request_scheduler_shell_job` | 2 | 1 | block 2 | [request_scheduler_shell_job](../rules/cases/request_scheduler_shell_job.toml) |
| `request_serialized_client_state` | 1 | 1 | block 1 | [request_serialized_client_state](../rules/cases/request_serialized_client_state.toml) |
| `request_server_side_script_put` | 1 | 1 | block 1 | [request_server_side_script_put](../rules/cases/request_server_side_script_put.toml) |
| `request_setup_state_reset` | 1 | 1 | block 1 | [request_setup_state_reset](../rules/cases/request_setup_state_reset.toml) |
| `request_template_loader_enable` | 2 | 1 | block 2 | [request_template_loader_enable](../rules/cases/request_template_loader_enable.toml) |
| `request_template_parameter` | 2 | 1 | block 2 | [request_template_parameter](../rules/cases/request_template_parameter.toml) |
| `request_template_source` | 2 | 1 | block 2 | [request_template_source](../rules/cases/request_template_source.toml) |
| `request_typed_parameter_deserialization` | 1 | 1 | block 1 | [request_typed_parameter_deserialization](../rules/cases/request_typed_parameter_deserialization.toml) |
| `request_typed_payload_deserialization` | 2 | 1 | block 2 | [request_typed_payload_deserialization](../rules/cases/request_typed_payload_deserialization.toml) |
| `request_upload_filename_override` | 1 | 1 | block 1 | [request_upload_filename_override](../rules/cases/request_upload_filename_override.toml) |
| `request_xml_polymorphic_gadget` | 2 | 2 | block 2 | [request_xml_polymorphic_gadget](../rules/cases/request_xml_polymorphic_gadget.toml) |
| `request_xxe_payload` | 2 | 1 | block 2 | [request_xxe_payload](../rules/cases/request_xxe_payload.toml) |
| `sql_derby_code_execution` | 2 | 1 | block 2 | [sql_derby_code_execution](../rules/cases/sql_derby_code_execution.toml) |
| `sql_h2_code_execution` | 2 | 1 | block 2 | [sql_h2_code_execution](../rules/cases/sql_h2_code_execution.toml) |
| `sql_policy` | 4 | 2 | block 3, log 1 | [sql_policy](../rules/cases/sql_policy.toml), [sql_userinput](../rules/cases/sql_userinput.toml) |
| `sql_userinput` | 1 | 1 | block 1 | [sql_userinput](../rules/cases/sql_userinput.toml) |
| `ssrf_aws` | 4 | 1 | block 3, log 1 | [ssrf_aws](../rules/cases/ssrf_aws.toml) |
| `ssrf_common` | 2 | 1 | block 2 | [ssrf_common](../rules/cases/ssrf_common.toml) |
| `ssrf_obfuscate` | 2 | 1 | block 1, log 1 | [ssrf_obfuscate](../rules/cases/ssrf_obfuscate.toml) |
| `ssrf_protocol` | 2 | 1 | block 1, log 1 | [ssrf_protocol](../rules/cases/ssrf_protocol.toml) |
| `ssrf_userinput` | 4 | 2 | block 4 | [ssrf_userinput](../rules/cases/ssrf_userinput.toml) |
| `webshell_file_put_contents` | 1 | 1 | block 1 | [webshell_file_put_contents](../rules/cases/webshell_file_put_contents.toml) |
| `webshell_ld_preload` | 1 | 1 | block 1 | [webshell_ld_preload](../rules/cases/webshell_ld_preload.toml) |
| `writeFile_generated_script` | 4 | 2 | block 4 | [file_generated_plot_script_command](../rules/cases/file_generated_plot_script_command.toml), [writeFile_generated_script](../rules/cases/writeFile_generated_script.toml) |
| `writeFile_reflect` | 2 | 1 | block 2 | [writeFile_reflect](../rules/cases/writeFile_reflect.toml) |
| `writeFile_script` | 10 | 3 | block 5, log 3, log (also) 2 | [writeFile_script](../rules/cases/writeFile_script.toml), [xml_decoder_webshell](../rules/cases/xml_decoder_webshell.toml) |
| `xml_decoder_runtime` | 13 | 5 | block 9, log 4 | [xml_decoder_runtime](../rules/cases/xml_decoder_runtime.toml) |
| `xml_decoder_webshell` | 7 | 2 | block 5, log 2 | [xml_decoder_webshell](../rules/cases/xml_decoder_webshell.toml) |
| `xpath_runtime` | 2 | 1 | block 2 | [xpath_runtime](../rules/cases/xpath_runtime.toml) |
| `xxe_file` | 1 | 1 | log (also) 1 | [xxe_file](../rules/cases/xxe_file.toml) |
| `xxe_protocol` | 8 | 2 | block 4, log 4 | [xxe_file](../rules/cases/xxe_file.toml), [xxe_protocol](../rules/cases/xxe_protocol.toml) |

Not covered on this engine, from [uncovered.toml](../rules/cases/uncovered.toml) and, for the ids marked `not wired`, from the `not_wired` object of the [catalogue](../rules/general.json):

- selected only by a loaded policy; the cases run with no policy: `command_reflect`, `deserialization_http_object_stream`, `directory_reflect`, `directory_unwanted`, `eval_regex`, `readFile_outsideWebroot`, `request_scanner`, `request_sql_identifier_injection`, `request_sql_sort_injection`, `response_dataLeak`, `sql_exception`, `sql_regex`, `xss_echo`, `xss_userinput`
- requires compiled JSP stack frames (org.apache.jsp.*) for default triggering or a loaded explicit policy on non-JSP stacks; the cases run with neither: `webshell_callable`, `webshell_command`, `webshell_eval`
- decided from a Windows named data stream path and selected only by a loaded policy; the probes run on Linux with no policy: `writeFile_NTFS`
- decided from a Windows UNC native library path (\\server\share\...); the probes run on Linux: `loadLibrary_unc`
- needs an expression engine on the driver's class path (EL, JEXL, Jiffle, OGNL, Groovy or MVEL, Spring Expression, Velocity, AviatorScript, BeanShell, QLExpress); the JDK ships none of them: `el_runtime`, `expression_runtime`, `jexl_runtime`, `jiffle_runtime`, `ognl_blacklist`, `ognl_length_limit`, `ognl_runtime`, `script_runtime`, `spel_runtime`, `template_runtime`
- needs a servlet container RequestDispatcher (Tomcat ApplicationDispatcher, Jetty Dispatcher, Undertow RequestDispatcherImpl) or JSTL ImportSupport on the driver's class path: `include_protocol`, `include_userinput`
- needs Rhino or a standalone Nashorn on the driver's class path; JDK 21 and 25 ship no JavaScript engine: `javascript_runtime`
- decided from the frames of a specific product on the stack (RocketMQ filter server, Solr RunExecutableListener, Spring bean init, RocketMQ configuration persistence); needs that product's classes: `command_config_injection`, `command_config_listener`, `command_spring_remote_init`, `writeFile_config_path`
- decided from the frames of a deserializing transport on the stack (cluster messaging, JMS ObjectMessage, logging socket server, WebLogic-style remoting, signed-object remoting, Spring Web Flow state); needs that transport: `deserialization_cluster_message`, `deserialization_jms_object_message`, `deserialization_logging_message`, `deserialization_remoting_transport`, `deserialization_signed_object`, `deserialization_webflow_state`
- a protected-file entity is stopped as xxe_protocol before the parser's file open; making xxe_file the leading rule needs xxe_protocol disabled, which the case control schema cannot express: `xxe_file`
- needs a third-party library on the driver's class path whose classes the hook instruments (fastjson, Hessian, a polymorphic JSON or XML binder, ActiveMQ OpenWire, Apache XML-RPC, Spring remoting or Spring context, args4j, MyBatis, Spark or YARN, DataEase): `deserialization_fastjson_resource_url`, `deserialization_hessian_type`, `deserialization_http_invoker`, `deserialization_polymorphic_type`, `deserialization_protocol_class`, `deserialization_xmlrpc_serialized`, `readFile_argument_expansion`, `request_jwt_verification_failure`, `request_remote_job_submission`, `spring_remote_config`, `sql_identifier_injection`
- decided from a multipart part's file name; the driver's stub request carries no multipart parts yet: `fileUpload_java_archive`, `fileUpload_multipart_exe`, `fileUpload_multipart_expression`, `fileUpload_multipart_html`, `fileUpload_multipart_script`, `fileUpload_path_traversal`
- ordinary remote registrations have a benign rule case; the primary-only rmi-registration-policy probe asserts the opt-in log and denial outside the cross-engine attack corpus: `deserialization_rmi_registry_bind`
- rmi-registration-policy verifies RMI rejection of a Class literal before the report receiver runs, and monitor-mode delivery; the ordinary lookup is in this corpus. The transport check contains only schema metadata.: `deserialization_rmi_transport`
- a host lookup the agent lets through outside a request would query DNS off the machine, and the probes send nothing off the machine: `dns_blacklist`
- file-read verifies the explicit primary callback with correlated and unrelated URI strings. FileInputStream opens a local report in the real filesystem cases. The Tomcat playground calls the callback directly.: `readFile_userinput_http`, `readFile_userinput_unwanted`
- opt-in semantic decision model probe; disabled by default and requires an active decision model broker endpoint: `command_semantic_decision`, `deserialization_semantic_decision`, `expression_semantic_decision`, `fileUpload_semantic_decision`, `jndi_semantic_decision`, `readFile_semantic_decision`, `request_semantic_decision`, `sql_semantic_decision`, `ssrf_semantic_decision`, `writeFile_semantic_decision`, `xxe_semantic_decision`

## Backport rule families (without the line prefix)

Each id that some case names on this engine: the attack cases that name it, the benign cases in the same files, and the effects those attack cases declare.

| Rule id | Attack cases | Benign cases | Declared effects | Case files |
|---|---:|---:|---|---|
| `archive_entry_traversal_write` | 4 | 1 | block 3, log 1 | [archive_traversal](../rules/cases/archive_traversal.toml) |
| `base64_avx512_tail_underflow` | 3 | 1 | block 3 | [base64_avx512_tail_underflow](../rules/cases/base64_avx512_tail_underflow.toml) |
| `classloader_remote_codebase` | 4 | 1 | block 3, log 1 | [classloader_remote](../rules/cases/classloader_remote.toml) |
| `command_dnslog` | 2 | 1 | block 2 | [command_dnslog](../rules/cases/command_dnslog.toml) |
| `command_error` | 2 | 1 | block 2 | [command_error](../rules/cases/command_error.toml) |
| `command_execution_exploit_primitive` | 7 | 3 | block 7 | [command_common](../rules/cases/command_common.toml), [webshell_ld_preload](../rules/cases/webshell_ld_preload.toml) |
| `command_execution_shell_meta` | 7 | 2 | block 7 | [command_userinput](../rules/cases/command_userinput.toml) |
| `deleteFile_userinput` | 2 | 1 | block 2 | [deleteFile_userinput](../rules/cases/deleteFile_userinput.toml) |
| `deserialization_gadget_class` | 7 | 2 | block 7 | [deserialization_blacklist](../rules/cases/deserialization_blacklist.toml), [deserialization_gadget](../rules/cases/deserialization_gadget.toml) |
| `directory_userinput` | 3 | 1 | block 3 | [directory_userinput](../rules/cases/directory_userinput.toml) |
| `file_generated_plot_script_command` | 2 | 1 | block 2 | [file_generated_plot_script_command](../rules/cases/file_generated_plot_script_command.toml) |
| `file_script_write` | 18 | 8 | block 13, log 3, log (also) 2 | [fileUpload_webdav](../rules/cases/fileUpload_webdav.toml), [link_webshell](../rules/cases/link_webshell.toml), [rename_webshell](../rules/cases/rename_webshell.toml), [webshell_file_put_contents](../rules/cases/webshell_file_put_contents.toml), [writeFile_reflect](../rules/cases/writeFile_reflect.toml), [writeFile_script](../rules/cases/writeFile_script.toml), [xml_decoder_webshell](../rules/cases/xml_decoder_webshell.toml) |
| `file_sensitive_read` | 9 | 4 | block 7, log 1, log (also) 1 | [readFile_unwanted](../rules/cases/readFile_unwanted.toml), [readFile_userinput](../rules/cases/readFile_userinput.toml), [xxe_file](../rules/cases/xxe_file.toml) |
| `jaas_jndi_remote_provider` | 1 | 2 | block 1 | [jndi_jaas_config](../rules/cases/jndi_jaas_config.toml) |
| `java_compile_runtime_execution` | 8 | 1 | block 5, log 3 | [java_compile_runtime](../rules/cases/java_compile_runtime.toml) |
| `jdbc_derby_code_loading` | 2 | 1 | block 2 | [jdbc_derby_code_loading](../rules/cases/jdbc_derby_code_loading.toml) |
| `jdbc_h2_code_execution` | 4 | 1 | block 3, log 1 | [jdbc_h2_init](../rules/cases/jdbc_h2_init.toml) |
| `jdbc_mysql_deserialization` | 5 | 1 | block 4, log 1 | [jdbc_mysql_deserialization](../rules/cases/jdbc_mysql_deserialization.toml) |
| `jmx_remote_config_source` | 1 | 1 | block 1 | [jmx_remote_config](../rules/cases/jmx_remote_config.toml) |
| `jmx_script_file_write` | 1 | 1 | block 1 | [jmx_file_write](../rules/cases/jmx_file_write.toml) |
| `jndi_remote_lookup` | 5 | 1 | block 5 | [jndi_disable_all](../rules/cases/jndi_disable_all.toml) |
| `request_debug_process_launch` | 2 | 1 | block 2 | [request_debug_process_launch](../rules/cases/request_debug_process_launch.toml) |
| `request_default_credential` | 2 | 1 | log 2 | [request_default_credential](../rules/cases/request_default_credential.toml) |
| `request_default_crypto_cookie` | 1 | 1 | block 1 | [request_default_crypto_cookie](../rules/cases/request_default_crypto_cookie.toml) |
| `request_default_jwt_secret` | 1 | 1 | block 1 | [request_default_jwt_secret](../rules/cases/request_default_jwt_secret.toml) |
| `request_dynamic_script_config` | 2 | 1 | block 2 | [request_dynamic_script_config](../rules/cases/request_dynamic_script_config.toml) |
| `request_empty_credential_bypass` | 1 | 1 | block 1 | [request_empty_credential_bypass](../rules/cases/request_empty_credential_bypass.toml) |
| `request_expression_header` | 1 | 1 | block 1 | [request_expression_header](../rules/cases/request_expression_header.toml) |
| `request_expression_parameter` | 3 | 2 | block 3 | [request_expression_parameter](../rules/cases/request_expression_parameter.toml) |
| `request_expression_parameter_name` | 1 | 1 | block 1 | [request_expression_parameter_name](../rules/cases/request_expression_parameter_name.toml) |
| `request_expression_path` | 1 | 1 | block 1 | [request_expression_path](../rules/cases/request_expression_path.toml) |
| `request_forged_include_attribute` | 1 | 1 | block 1 | [request_forged_include_attribute](../rules/cases/request_forged_include_attribute.toml) |
| `request_internal_forward` | 1 | 1 | block 1 | [request_internal_forward](../rules/cases/request_internal_forward.toml) |
| `request_internal_identity` | 1 | 1 | block 1 | [request_internal_identity](../rules/cases/request_internal_identity.toml) |
| `request_java_bean_pollution` | 1 | 1 | block 1 | [request_java_bean_pollution](../rules/cases/request_java_bean_pollution.toml) |
| `request_jndi_lookup` | 2 | 1 | block 2 | [request_jndi_lookup](../rules/cases/request_jndi_lookup.toml) |
| `request_json_patch_expression` | 3 | 2 | block 3 | [request_json_patch_expression](../rules/cases/request_json_patch_expression.toml) |
| `request_message_selector_expression` | 2 | 1 | block 2 | [request_message_selector_expression](../rules/cases/request_message_selector_expression.toml) |
| `request_ogc_filter_sql_injection` | 1 | 1 | block 1 | [request_ogc_filter_sql_injection](../rules/cases/request_ogc_filter_sql_injection.toml) |
| `request_path_confusion` | 4 | 3 | block 4 | [request_internal_resource](../rules/cases/request_internal_resource.toml), [request_path_confusion](../rules/cases/request_path_confusion.toml) |
| `request_plot_command_injection` | 1 | 1 | block 1 | [request_plot_command_injection](../rules/cases/request_plot_command_injection.toml) |
| `request_remote_content_stream` | 1 | 1 | block 1 | [request_remote_content_stream](../rules/cases/request_remote_content_stream.toml) |
| `request_remote_import_script_write` | 1 | 1 | block 1 | [request_remote_import_script_write](../rules/cases/request_remote_import_script_write.toml) |
| `request_repository_webroot_write` | 1 | 1 | block 1 | [request_repository_webroot_write](../rules/cases/request_repository_webroot_write.toml) |
| `request_scheduler_shell_job` | 2 | 1 | block 2 | [request_scheduler_shell_job](../rules/cases/request_scheduler_shell_job.toml) |
| `request_serialized_client_state` | 1 | 1 | block 1 | [request_serialized_client_state](../rules/cases/request_serialized_client_state.toml) |
| `request_server_side_script_put` | 1 | 1 | block 1 | [request_server_side_script_put](../rules/cases/request_server_side_script_put.toml) |
| `request_session_file_deserialization` | 1 | 1 | block 1 | [request_session_file_deserialization](../rules/cases/request_session_file_deserialization.toml) |
| `request_setup_state_reset` | 1 | 1 | block 1 | [request_setup_state_reset](../rules/cases/request_setup_state_reset.toml) |
| `request_template_loader_enable` | 2 | 1 | block 2 | [request_template_loader_enable](../rules/cases/request_template_loader_enable.toml) |
| `request_template_parameter` | 2 | 1 | block 2 | [request_template_parameter](../rules/cases/request_template_parameter.toml) |
| `request_template_source` | 2 | 1 | block 2 | [request_template_source](../rules/cases/request_template_source.toml) |
| `request_typed_parameter_deserialization` | 1 | 1 | block 1 | [request_typed_parameter_deserialization](../rules/cases/request_typed_parameter_deserialization.toml) |
| `request_typed_payload_deserialization` | 2 | 1 | block 2 | [request_typed_payload_deserialization](../rules/cases/request_typed_payload_deserialization.toml) |
| `request_upload_filename_override` | 1 | 1 | block 1 | [request_upload_filename_override](../rules/cases/request_upload_filename_override.toml) |
| `request_xml_polymorphic_gadget` | 2 | 2 | block 2 | [request_xml_polymorphic_gadget](../rules/cases/request_xml_polymorphic_gadget.toml) |
| `request_xxe_payload` | 2 | 1 | block 2 | [request_xxe_payload](../rules/cases/request_xxe_payload.toml) |
| `sql_derby_code_execution` | 2 | 1 | block 2 | [sql_derby_code_execution](../rules/cases/sql_derby_code_execution.toml) |
| `sql_h2_code_execution` | 2 | 1 | block 2 | [sql_h2_code_execution](../rules/cases/sql_h2_code_execution.toml) |
| `sql_statement_injection` | 5 | 2 | block 4, log 1 | [sql_policy](../rules/cases/sql_policy.toml), [sql_userinput](../rules/cases/sql_userinput.toml) |
| `ssrf_cloud_metadata` | 4 | 1 | block 3, log 1 | [ssrf_aws](../rules/cases/ssrf_aws.toml) |
| `ssrf_common` | 2 | 1 | block 2 | [ssrf_common](../rules/cases/ssrf_common.toml) |
| `ssrf_loopback_admin` | 2 | 2 | block 2 | [ssrf_userinput](../rules/cases/ssrf_userinput.toml) |
| `ssrf_obfuscate` | 2 | 1 | block 1, log 1 | [ssrf_obfuscate](../rules/cases/ssrf_obfuscate.toml) |
| `ssrf_protocol` | 2 | 1 | block 1, log 1 | [ssrf_protocol](../rules/cases/ssrf_protocol.toml) |
| `ssrf_request_parameter_url` | 2 | 2 | block 2 | [ssrf_userinput](../rules/cases/ssrf_userinput.toml) |
| `writeFile_generated_script` | 2 | 1 | block 2 | [writeFile_generated_script](../rules/cases/writeFile_generated_script.toml) |
| `xml_decoder_runtime_execution` | 13 | 5 | block 9, log 4 | [xml_decoder_runtime](../rules/cases/xml_decoder_runtime.toml) |
| `xml_decoder_script_file_write` | 7 | 2 | block 5, log 2 | [xml_decoder_webshell](../rules/cases/xml_decoder_webshell.toml) |
| `xpath_runtime` | 2 | 1 | block 2 | [xpath_runtime](../rules/cases/xpath_runtime.toml) |
| `xxe_external_entity_protocol` | 8 | 2 | block 4, log 4 | [xxe_file](../rules/cases/xxe_file.toml), [xxe_protocol](../rules/cases/xxe_protocol.toml) |

Not covered on this engine, from [uncovered.toml](../rules/cases/uncovered.toml) and, for the ids marked `not wired`, from the `not_wired` object of the [catalogue](../rules/general.json):

- decided from a multipart part's file name; the driver's stub request carries no multipart parts yet: `fileUpload_java_archive`, `fileUpload_multipart_exe`, `fileUpload_multipart_expression`, `fileUpload_multipart_html`, `fileUpload_multipart_script`, `fileUpload_path_traversal`
- needs an expression engine on the driver's class path (a Unified EL implementation, Commons JEXL); the JDK ships neither: `el_runtime_execution`, `jexl_runtime_execution`
- needs a JSR-223 script engine: JDK 8 and 11 ship Nashorn, JDK 17 and 21 ship none, so one expectation cannot hold on every backport line: `script_engine_runtime_execution`
- needs a third-party library on the driver's class path whose classes the hook instruments (fastjson, Hessian, ActiveMQ OpenWire, DataEase, Spark or YARN, SkyWalking or MyBatis): `deserialization_fastjson_resource_url`, `deserialization_hessian_type`, `deserialization_protocol_class`, `request_jwt_verification_failure`, `request_remote_job_submission`, `sql_identifier_injection`
- opt-in semantic decision model probe; disabled by default and requires an active decision model broker endpoint: `command_semantic_decision`, `deserialization_semantic_decision`, `expression_semantic_decision`, `fileUpload_semantic_decision`, `jndi_semantic_decision`, `readFile_semantic_decision`, `request_semantic_decision`, `sql_semantic_decision`, `ssrf_semantic_decision`, `writeFile_semantic_decision`, `xxe_semantic_decision`

## Where the engines differ

Attack cases whose effect differs between the primary and the backports, grouped by the pair of effects.

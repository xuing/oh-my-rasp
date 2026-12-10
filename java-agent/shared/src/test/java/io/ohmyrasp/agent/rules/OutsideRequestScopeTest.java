package io.ohmyrasp.agent.rules;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * The block-scope classes both engines decide with (docs/detection.md, "Outside an HTTP request", has the table):
 * which findings block outside a request whatever {@code outside_request} says, which follow it, and which block only
 * inside a request.
 */
final class OutsideRequestScopeTest {
  @Test
  void anExploitShapedArgumentIsIntrinsicOnBothEngines() {
    String[][] intrinsic = {
      {"base64_avx512_tail_underflow", null},
      {"jndi_disable_all", "url_scheme_selection"},
      {"jndi_remote_lookup", null},
      {"jndi_jaas_config", null},
      {"jaas_jndi_remote_provider", null},
      {"deserialization_gadget", null},
      {"deserialization_gadget_class", "resolved_class"},
      {"deserialization_protocol_class", "non_throwable_constructor"},
      {"deserialization_hessian_type", null},
      {"deserialization_fastjson_resource_url", null},
      {"deserialization_xmlrpc_serialized", null},
      {"command_spring_remote_init", "remote_bean_init_dispatch"},
      {"command_execution_exploit_primitive", "remote_bean_init_dispatch"},
      {"command_common", null},
      {"command_execution_exploit_primitive", "command_arguments"},
      {"command_execution_exploit_primitive", "object_deserialization"},
      // An expression language reaching the process API: Struts OGNL in a filter, SpEL under WebFlux.
      {"spel_runtime", "expression_evaluation"},
      {"command_execution_exploit_primitive", "expression_evaluation"},
      {"command_execution_exploit_primitive", "xml_deserialization"},
      {"command_config_injection", "configuration_launcher"},
      {"command_execution_shell_meta", "configuration_launcher"},
      {"request_jwt_verification_failure", "rejected_token_dispatch"},
      // The CXF XOP attachment that opened a host file: ssrf_protocol on the primary, a file read on the backports.
      {"ssrf_protocol", "attachment_file_open"},
      {"file_sensitive_read", "attachment_file_open"},
    };
    for (String[] row : intrinsic) {
      assertEquals(OutsideRequest.INTRINSIC, OutsideRequest.scope(row[0], row[1]), row[0] + "/" + row[1]);
    }
  }

  /**
   * A remote class, a remote Spring configuration, a remote DTD or entity is request-only, while the cloud metadata address follows the
   * setting, as the backports blocked them on main: a queued message or a worker can choose each of them.
   */
  @Test
  void aRemoteResourceAndTheMetadataAddressFollowTheSettingOnBothEngines() {
    String[][] context = {
      {"ssrf_aws", null},
      {"ssrf_aws", "http_transport_acquire"},
      {"ssrf_cloud_metadata", null},
      {"classloader_remote", "url_class_definition"},
      {"classloader_remote", "rmi_codebase_loader_selection"},
      {"classloader_remote_codebase", null},
      {"spring_remote_config", null},
    };
    for (String[] row : context) {
      assertEquals(OutsideRequest.CONTEXT, OutsideRequest.scope(row[0], row[1]), row[0] + "/" + row[1]);
    }
  }

  /** The primary's request-defined SSRF rules, which have no backport counterpart, log outside a request. */
  @Test
  void thePrimarysRequestDefinedSsrfRulesAreRequestOnly() {
    String[][] requestOnly = {
      {"ssrf_protocol", null},
      {"ssrf_obfuscate", null},
      {"ssrf_userinput", null},
      {"ssrf_userinput", "destination_only"},
    };
    for (String[] row : requestOnly) {
      assertEquals(OutsideRequest.REQUEST_ONLY, OutsideRequest.scope(row[0], row[1]), row[0] + "/" + row[1]);
    }
  }


  /** Compilation rules and the benign write and local-entity bases are request-only; exploit shapes stay context. */
  @Test
  void compilationsAndSelectedBasesAreRequestOnly() {
    String[][] requestOnly = {
      {"java_compile_runtime", null},
      {"java_compile_runtime_execution", null},
      {"script_runtime", "script_evaluation"},
      {"command_execution_exploit_primitive", "script_evaluation"},
      {"writeFile_script", "deployment_artifact"},
      {"file_script_write", "deployment_artifact"},
      {"writeFile_script", "source_webroot"},
      {"file_script_write", "source_webroot"},
      {"xxe_protocol", "local_entity"},
      {"xxe_external_entity_protocol", "local_entity"},
    };
    for (String[] row : requestOnly) {
      assertEquals(OutsideRequest.REQUEST_ONLY, OutsideRequest.scope(row[0], row[1]), row[0] + "/" + row[1]);
    }
    assertEquals(OutsideRequest.CONTEXT, OutsideRequest.scope("writeFile_script", "path_traversal"));
    assertEquals(OutsideRequest.CONTEXT, OutsideRequest.scope("file_script_write", "webroot_script"));
    assertEquals(OutsideRequest.REQUEST_ONLY, OutsideRequest.scope("xxe_protocol", "parser_url_open"));
    assertEquals(OutsideRequest.CONTEXT, OutsideRequest.scope("xxe_protocol", "protected_host_entity"));
    assertEquals(OutsideRequest.CONTEXT, OutsideRequest.scope("xxe_external_entity_protocol", "protected_host_entity"));
  }

  /** A frame of a listed SDK class, or of a class nested in one, names the client; a longer name does not. */
  @Test
  void aCloudMetadataClientIsAListedSdkClassOnTheStack() {
    assertEquals("software.amazon.awssdk.auth.credentials.InstanceProfileCredentialsProvider",
        OutsideRequest.cloudMetadataClient(stack("java.net.URL", "com.acme.Worker",
            "software.amazon.awssdk.auth.credentials.InstanceProfileCredentialsProvider", "java.lang.Thread")));
    assertEquals("com.amazonaws.internal.EC2ResourceFetcher",
        OutsideRequest.cloudMetadataClient(stack("com.amazonaws.internal.EC2ResourceFetcher$1")));
    assertEquals("software.amazon.awssdk.imds.internal.DefaultEc2MetadataClient",
        OutsideRequest.cloudMetadataClient(stack("software.amazon.awssdk.imds.internal.DefaultEc2MetadataClient")));
    assertEquals("com.google.auth.oauth2.ComputeEngineCredentials",
        OutsideRequest.cloudMetadataClient(stack("com.google.auth.oauth2.ComputeEngineCredentials")));
    assertNull(OutsideRequest.cloudMetadataClient(
        stack("software.amazon.awssdk.auth.credentials.InstanceProfileCredentialsProviderShim")));
    assertNull(OutsideRequest.cloudMetadataClient(stack("com.acme.MetadataReader", "java.lang.Thread")));
    assertNull(OutsideRequest.cloudMetadataClient(null));
  }

  /** From a plain thread, with no SDK class on its stack, the metadata address follows the setting. */
  @Test
  void withoutAnSdkFrameTheMetadataAddressStaysContextDependent() {
    assertEquals(OutsideRequest.CONTEXT, OutsideRequest.scopeHere("ssrf_aws", null, false));
    assertEquals(OutsideRequest.CONTEXT, OutsideRequest.scopeHere("ssrf_cloud_metadata", null, false));
    assertEquals(OutsideRequest.INTRINSIC, OutsideRequest.scopeHere("jndi_remote_lookup", null, false));
  }

  private static StackTraceElement[] stack(String... classes) {
    StackTraceElement[] stack = new StackTraceElement[classes.length];
    for (int i = 0; i < classes.length; i++) {
      stack[i] = new StackTraceElement(classes[i], "run", null, -1);
    }
    return stack;
  }

  @Test
  void everythingElseFollowsTheSetting() {
    String[][] context = {
      {"readFile_unwanted", null},
      {"file_sensitive_read", null},
      {"writeFile_script", null},
      {"file_script_write", null},
      {"jdbc_mysql_deserialization", null},
      {"xml_decoder_runtime", null},
      {"ssrf_common", null},
      {"command_dnslog", null},
      {"command_config_listener", null},
      {"command_execution_exploit_primitive", "configured_listener"},
      // Database routines and scheduled shell jobs start processes on purpose too.
      {"command_execution_exploit_primitive", "database_stack"},
      {"command_execution_shell_meta", "scheduled_script"},
      {"archive_traversal", null},
      // Expression text with a runtime primitive (CodeExecutionDetector), not an evaluator frame alone.
      {"spel_runtime", null},
      {null, null},
    };
    for (String[] row : context) {
      assertEquals(OutsideRequest.CONTEXT, OutsideRequest.scope(row[0], row[1]), row[0] + "/" + row[1]);
    }
  }

  @Test
  void requestEvidenceAlwaysPermitsAndOutsideTheClassDecides() {
    for (int scope : new int[] {OutsideRequest.CONTEXT, OutsideRequest.INTRINSIC, OutsideRequest.REQUEST_ONLY}) {
      assertTrue(OutsideRequest.mayBlock(scope, true, false), "inside a request, scope " + scope);
      assertTrue(OutsideRequest.mayBlock(scope, true, true), "inside a request, scope " + scope);
    }
    assertTrue(OutsideRequest.mayBlock(OutsideRequest.INTRINSIC, false, false), "intrinsic with log");
    assertFalse(OutsideRequest.mayBlock(OutsideRequest.REQUEST_ONLY, false, true), "request-only with block");
    assertTrue(OutsideRequest.mayBlock(OutsideRequest.CONTEXT, false, true));
    assertFalse(OutsideRequest.mayBlock(OutsideRequest.CONTEXT, false, false));
  }

  @Test
  void theFamilyIsTheRuleWithoutTheLinePrefix() {
    assertEquals("jndi_remote_lookup", OutsideRequest.family("java8_jndi_remote_lookup"));
    assertEquals("file_sensitive_read", OutsideRequest.family("java11_file_sensitive_read"));
    assertEquals("ssrf_cloud_metadata", OutsideRequest.family("java17_ssrf_cloud_metadata"));
    assertEquals("javascript_runtime", OutsideRequest.family("javascript_runtime"));
    assertEquals("java_compile_runtime", OutsideRequest.family("java_compile_runtime"));
    assertEquals("jndi_disable_all", OutsideRequest.family("jndi_disable_all"));
    assertEquals(null, OutsideRequest.family(null));
  }
}

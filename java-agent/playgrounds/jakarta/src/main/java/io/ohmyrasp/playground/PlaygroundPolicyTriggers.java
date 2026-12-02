package io.ohmyrasp.playground;

import jakarta.servlet.http.HttpServletRequest;
import java.io.File;
import java.net.URI;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

final class PlaygroundPolicyTriggers {
  @FunctionalInterface
  interface PolicyAction {
    void execute(HttpServletRequest request) throws Exception;
  }

  @FunctionalInterface
  private interface PolicyHandler {
    String handle(HttpServletRequest request) throws Exception;
  }

  record SyntheticRequest(
      String method,
      String path,
      String query,
      Map<String, List<String>> params,
      Map<String, String> headers,
      String body) {
    SyntheticRequest(
        String method,
        String path,
        String query,
        Map<String, List<String>> params,
        Map<String, String> headers) {
      this(method, path, query, params, headers, null);
    }

    void fire() throws Exception {
      if (body == null) {
        PlaygroundSupport.syntheticRequest(method, path, query, params, headers);
      } else {
        PlaygroundSupport.syntheticRequestWithBody(method, path, query, params, headers, body);
      }
    }
  }

  static final class PolicyRegistry {
    private final Map<String, PolicyHandler> entries = new LinkedHashMap<>();

    void add(String policyId, PolicyAction action) {
      addHandler(
          policyId,
          request -> {
            action.execute(request);
            return "policy " + policyId + " triggered";
          });
    }

    void addStaticResponse(String policyId, String responseText) {
      addHandler(policyId, ignored -> responseText);
    }

    void addStaticResponses(List<String> policyIds, String responseText) {
      for (String policyId : policyIds) {
        addStaticResponse(policyId, responseText);
      }
    }

    void addRequest(String policyId, SyntheticRequest spec) {
      add(policyId, ignored -> spec.fire());
    }

    private void addHandler(String policyId, PolicyHandler handler) {
      if (entries.putIfAbsent(policyId, handler) != null) {
        throw new IllegalStateException("duplicate playground policy trigger: " + policyId);
      }
    }

    Map<String, PolicyHandler> build() {
      return Collections.unmodifiableMap(entries);
    }
  }

  private static final Map<String, PolicyHandler> POLICIES = buildPolicies();

  private PlaygroundPolicyTriggers() {}

  private static Map<String, PolicyHandler> buildPolicies() {
    PolicyRegistry registry = new PolicyRegistry();
    PlaygroundRequestPolicies.registerAll(registry);
    PlaygroundRequestBodyPolicies.registerAll(registry);
    registerSinkPolicies(registry);
    return registry.build();
  }

  static String trigger(String policy, HttpServletRequest request) throws Exception {
    PolicyHandler handler = POLICIES.get(policy);
    if (handler == null) {
      throw new IllegalArgumentException("unknown policy: " + policy);
    }
    return handler.handle(request);
  }

  private static void registerSinkPolicies(PolicyRegistry registry) {
    registry.add(
        "sql-exception",
        request ->
            PlaygroundSupport.hook(
              "beforeSqlException",
              new Class<?>[] {String.class, String.class, String.class, String.class, String.class},
              "mysql",
              "1064",
              "",
              "You have an error in your SQL syntax",
              "select * from where"));
    registry.add(
        "sql-policy",
        request ->
            PlaygroundSupport.hook(
              "beforeSql",
              new Class<?>[] {String.class},
              "select sleep(3)"));
    registry.add(
        "sql-regex",
        request ->
            PlaygroundSupport.hook(
              "beforeSqlRegex",
              new Class<?>[] {String.class, String.class},
              "select table_name from information_schema.tables",
              "information_schema"));
    registry.add(
        "sql-derby-code",
        request ->
            PlaygroundSupport.hook("beforeSql", new Class<?>[] {String.class}, PlaygroundPayloads.derbyCodeLoadingSql()));
    registry.add(
        "ssrf-userinput",
        request ->
            PlaygroundSupport.hook(
              "beforeUrlOpen",
              new Class<?>[] {Object.class},
              PlaygroundSupport.value(request, "url", "http://127.0.0.1/admin")));
    registry.add(
        "ssrf-geoserver-testwfspost",
        request ->
            PlaygroundSupport.hook(
              "beforeUrlOpen",
              new Class<?>[] {Object.class},
              URI.create(PlaygroundSupport.value(request, "url", "http://127.0.0.1/geoserver/../")).toURL()));
    registry.add(
        "ssrf-common",
        request ->
            PlaygroundSupport.hook("beforeUrlOpen", new Class<?>[] {Object.class}, "http://probe.dnslog.cn/a"));
    registry.add(
        "ssrf-protocol",
        request ->
            PlaygroundSupport.hook("beforeUrlOpen", new Class<?>[] {Object.class}, "gopher://127.0.0.1:6379/_info"));
    registry.add(
        "ssrf-obfuscate",
        request ->
            PlaygroundSupport.hook("beforeUrlOpen", new Class<?>[] {Object.class}, "http://2130706433/"));
    registry.add(
        "read-http",
        request ->
            PlaygroundSupport.hook(
              "beforeFileRead",
              new Class<?>[] {String.class},
              PlaygroundSupport.value(request, "file", "http://127.0.0.1/internal")));
    registry.add(
        "read-unwanted",
        request ->
            PlaygroundSupport.hook(
              "beforeFileRead",
              new Class<?>[] {String.class},
              PlaygroundSupport.value(request, "file", "file:///etc/passwd")));
    registry.add(
        "argument-file-expansion",
        request ->
            PlaygroundSupport.hook(
              "beforeArgumentFileExpansion",
              new Class<?>[] {Object.class},
              (Object) PlaygroundSupport.argumentFileExpansionArguments(request)));
    registry.add(
        "write-ntfs",
        request ->
            PlaygroundSupport.hook("beforeFileWrite", new Class<?>[] {String.class}, "upload.txt::$DATA"));
    registry.add(
        "write-config-path",
        request ->
            PlaygroundSupport.hook(
              "beforeFileWrite",
              new Class<?>[] {String.class, List.class},
              PlaygroundSupport.value(request, "path", "/tmp/success"),
              List.of(
                  "org.apache.rocketmq.remoting.Configuration",
                  "org.apache.rocketmq.common.MixAll")));
    registry.add(
        "write-rocketmq-cve-2023-37582-config-path",
        request ->
            PlaygroundSupport.hook(
              "beforeFileWrite",
              new Class<?>[] {String.class, List.class},
              PlaygroundSupport.value(request, "path", "/tmp/success"),
              List.of(
                  "org.apache.rocketmq.remoting.Configuration",
                  "org.apache.rocketmq.common.MixAll")));
    registry.add(
        "write-generated-script",
        request -> {
          String payload = PlaygroundSupport.value(request, "payload", "[0:system('touch /tmp/success')]");
          PlaygroundSupport.hook(
          "beforeGeneratedScriptFileWrite",
          new Class<?>[] {Object.class, Object.class},
          "/tmp/opentsdb-graph.gnuplot",
          "set yrange " + payload + "\nplot '-' using 1:2");
        });
    registry.add(
        "write-generated-script-key",
        request -> {
          String payload = PlaygroundSupport.value(request, "payload", ";system \"touch /tmp/poc\" \"");
          PlaygroundSupport.hook(
          "beforeGeneratedScriptFileWrite",
          new Class<?>[] {Object.class, Object.class},
          "/tmp/tsd-graph.gp",
          "set key " + payload + "\nplot '-' using 1:2");
        });
    registry.add(
        "remote-job-submission",
        request ->
            PlaygroundSupport.hook(
              "beforeRemoteJobSubmission",
              new Class<?>[] {String.class, String.class},
              "Spark REST",
              PlaygroundPayloads.remoteJobDescriptor()));
    registry.add(
        "remote-hadoop-yarn-command-submission",
        request ->
            PlaygroundSupport.hook(
              "beforeRemoteJobSubmission",
              new Class<?>[] {String.class, String.class},
              "YARN",
              PlaygroundPayloads.hadoopYarnJobDescriptor()));
    registry.add(
        "include-userinput",
        request ->
            PlaygroundSupport.hook(
              "beforeInclude",
              new Class<?>[] {String.class, String.class, String.class},
              PlaygroundSupport.value(request, "file", "/etc/passwd"),
              PlaygroundSupport.value(request, "file", "/etc/passwd"),
              "include"));
    registry.add(
        "include-protocol",
        request ->
            PlaygroundSupport.hook(
              "beforeInclude",
              new Class<?>[] {String.class, String.class, String.class},
              "jar://file:/tmp/a.jar!/x",
              "",
              "include"));
    registry.add(
        "directory-reflect",
        request ->
            File.class.getMethod("list").invoke(new File(System.getProperty("java.io.tmpdir"))));
    registry.add(
        "xxe-protocol",
        request ->
            PlaygroundSupport.hook(
              "beforeXmlEntity",
              new Class<?>[] {String.class, Object.class},
              "xxe",
              "http://example.com/evil.dtd"));
    registry.add(
        "xxe-file",
        request ->
            PlaygroundSupport.hook("beforeXxeFileRead", new Class<?>[] {String.class}, "/etc/passwd"));
    registry.add(
        "xml-attachment",
        request ->
            PlaygroundSupport.hook(
              "beforeXmlAttachmentReference",
              new Class<?>[] {String.class, String.class},
              "cxf-aegis-xop",
              PlaygroundSupport.value(request, "href", "file:///etc/hosts")));
    registry.add(
        "upload-script",
        request ->
            PlaygroundSupport.hook("beforeFileUpload", new Class<?>[] {String.class}, "shell.jsp"));
    registry.add(
        "upload-expression-filename",
        request ->
            PlaygroundSupport.hook(
              "beforeFileUpload",
              new Class<?>[] {String.class},
              "%{#context['com.opensymphony.xwork2.dispatcher.HttpServletResponse']"
                  + ".addHeader('X-Test',233*233)}\u0000b"));
    registry.add(
        "upload-traversal",
        request ->
            PlaygroundSupport.hook(
              "beforeFileUpload",
              new Class<?>[] {String.class},
              PlaygroundSupport.value(request, "filename", "../../../../../../tmp/success")));
    registry.add(
        "upload-html",
        request ->
            PlaygroundSupport.hook("beforeFileUpload", new Class<?>[] {String.class}, "phish.html"));
    registry.add(
        "upload-exe",
        request ->
            PlaygroundSupport.hook("beforeFileUpload", new Class<?>[] {String.class}, "dropper.exe"));
    registry.add(
        "plugin-upload",
        request ->
            PlaygroundSupport.hook("beforeFileUpload", new Class<?>[] {String.class}, "Evil.jar"));
    registry.add(
        "webdav",
        request ->
            PlaygroundSupport.hook(
              "beforeWebdavUpload",
              new Class<?>[] {String.class, String.class, String.class},
              "avatar.jpg",
              "shell.jsp",
              "MOVE"));
    registry.add(
        "webdav-unsafe-destination",
        request ->
            PlaygroundSupport.hook(
              "beforeWebdavUpload",
              new Class<?>[] {String.class, String.class, String.class},
              "/fileserver/1.txt",
              "file:///etc/cron.d/root",
              "MOVE"));
    registry.add(
        "rename",
        request ->
            PlaygroundSupport.hook("beforeRename", new Class<?>[] {String.class, String.class}, "avatar.jpg", "shell.jsp"));
    registry.add(
        "link",
        request ->
            PlaygroundSupport.hook(
              "beforeLink",
              new Class<?>[] {String.class, String.class, String.class},
              "avatar.jpg",
              "shell.jsp",
              "hard"));
    registry.add(
        "deserialization-gadget",
        request ->
            PlaygroundSupport.hook(
              "beforeDeserializationClass",
              new Class<?>[] {String.class},
              PlaygroundSupport.value(request, "class", "bsh.XThis")));
    registry.add(
        "deserialization-cluster-message",
        request ->
            PlaygroundSupport.hook(
              "beforeSyntheticDeserializationClass",
              new Class<?>[] {String.class, List.class},
              "org.apache.commons.collections.functors.InvokerTransformer",
              List.of(
                  "org.apache.catalina.tribes.group.interceptors.EncryptInterceptor",
                  "org.apache.catalina.tribes.io.XByteBuffer",
                  "org.apache.catalina.tribes.transport.nio.NioReplicationTask")));
    registry.add(
        "deserialization-logging-message",
        request ->
            PlaygroundSupport.hook(
              "beforeSyntheticDeserializationClass",
              new Class<?>[] {String.class, List.class},
              "org.apache.commons.collections.functors.InvokerTransformer",
              List.of(
                  "org.apache.logging.log4j.core.net.server.ObjectInputStreamLogEventBridge",
                  "org.apache.logging.log4j.core.net.server.TcpSocketServer",
                  "org.apache.logging.log4j.core.net.server.AbstractSocketServer")));
    registry.add(
        "deserialization-webflow-state",
        request ->
            PlaygroundSupport.hook(
              "beforeSyntheticDeserializationClass",
              new Class<?>[] {String.class, List.class},
              "org.apache.commons.collections4.functors.InvokerTransformer",
              List.of(
                  "org.jasig.cas.util.EncryptedTranscoder",
                  "org.springframework.webflow.execution.repository.support.ClientFlowExecutionRepository",
                  "org.springframework.webflow.execution.repository.snapshot.SerializedFlowExecutionSnapshot",
                  "java.io.ObjectInputStream")));
    registry.add(
        "deserialization-rmi-transport",
        request ->
            PlaygroundSupport.hook(
              "beforeSyntheticDeserializationClass",
              new Class<?>[] {String.class, List.class},
              "bsh.XThis",
              List.of(
                  "sun.rmi.server.UnicastServerRef",
                  "sun.rmi.transport.Transport",
                  "sun.rmi.transport.tcp.TCPTransport",
                  "org.apache.jmeter.engine.RemoteJMeterEngineImpl")));
    registry.add(
        "deserialization-remoting-transport",
        request ->
            PlaygroundSupport.hook(
              "beforeSyntheticDeserializationClass",
              new Class<?>[] {String.class, List.class},
              "sun.rmi.server.UnicastRef",
              List.of(
                  "weblogic.rjvm.InboundMsgAbbrev",
                  "weblogic.rjvm.MsgAbbrevInputStream",
                  "weblogic.protocol.ServerChannelInputStream",
                  "weblogic.socket.SocketMuxer")));
    registry.add(
        "deserialization-weblogic-cve-2018-2628-t3-jrmpclient",
        request ->
            PlaygroundSupport.hook(
              "beforeSyntheticDeserializationClass",
              new Class<?>[] {String.class, List.class},
              "sun.rmi.server.UnicastRef",
              List.of(
                  "weblogic.rjvm.InboundMsgAbbrev",
                  "weblogic.rjvm.MsgAbbrevInputStream",
                  "weblogic.protocol.ServerChannelInputStream",
                  "weblogic.socket.SocketMuxer")));
    registry.add(
        "deserialization-weblogic-cve-2023-21839-iiop-jndi",
        request ->
            PlaygroundSupport.hook(
              "beforeSyntheticDeserializationClass",
              new Class<?>[] {String.class, List.class},
              "com.sun.rowset.JdbcRowSetImpl",
              List.of(
                  "weblogic.iiop.IIOPInputStream",
                  "weblogic.iiop.ServerIIOPConnection",
                  "weblogic.rmi.internal.BasicServerRef")));
    registry.add(
        "deserialization-jms-object-message",
        request ->
            PlaygroundSupport.hook(
              "beforeSyntheticDeserializationClass",
              new Class<?>[] {String.class, List.class},
              "com.rometools.rome.feed.impl.ToStringBean",
              List.of(
                  "org.apache.activemq.command.ActiveMQObjectMessage",
                  "org.apache.activemq.util.ClassLoadingAwareObjectInputStream",
                  "java.io.ObjectInputStream",
                  "org.apache.activemq.web.MessageServletSupport")));
    registry.add(
        "deserialization-signed-object",
        request ->
            PlaygroundSupport.hook(
              "beforeSyntheticDeserializationClass",
              new Class<?>[] {String.class, List.class},
              "java.security.SignedObject",
              List.of(
                  "hudson.cli.CLICommand",
                  "hudson.cli.CliManagerImpl",
                  "hudson.remoting.ObjectInputStreamEx",
                  "java.io.ObjectInputStream")));
    registry.add(
        "deserialization-session-file",
        request ->
            PlaygroundSupport.hook(
              "beforeSessionDeserialization",
              new Class<?>[] {String.class, String.class},
              PlaygroundSupport.value(request, "id", ".deserialize"),
              "TomcatFileStore"));
    registry.addStaticResponse("deserialization-protocol-class", "OpenWire type declared");
    registry.addStaticResponses(
        List.of("deserialization-http-invoker", "deserialization-http-object-stream"),
        "Object stream declared");
    registry.addStaticResponse("deserialization-hessian-type", "Hessian type declared");
    registry.addStaticResponse("deserialization-xmlrpc-serialized", "XML-RPC extension declared");
    registry.add(
        "deserialization-rmi-registry-bind",
        request ->
            PlaygroundSupport.hook(
              "beforeRmiRegistryBind",
              new Class<?>[] {String.class, String.class, Object.class, List.class},
              "bind",
              "pwn",
              PlaygroundSupport.remoteProxy(),
              PlaygroundPayloads.rmiRegistryStack()));
    registry.add(
        "deserialization-rmi-registry-bind-bypass",
        request ->
            PlaygroundSupport.hook(
              "beforeSyntheticRmiRegistryBind",
              new Class<?>[] {String.class, String.class, String.class, List.class},
              "rebind",
              "pwn",
              "sun.rmi.server.UnicastRef",
              PlaygroundPayloads.rmiRegistryStack()));
    registry.add(
        "ognl",
        request ->
            PlaygroundSupport.hook(
              "beforeOgnl",
              new Class<?>[] {String.class},
              "@java.lang.Runtime@getRuntime().exec('id')"));
    registry.add(
        "ognl-length",
        request ->
            PlaygroundSupport.hook("beforeOgnl", new Class<?>[] {String.class}, "a".repeat(401)));
    registry.add(
        "spel",
        request ->
            PlaygroundSupport.hook(
              "beforeExpressionEvaluation",
              new Class<?>[] {String.class, Object.class},
              "spel",
              PlaygroundSupport.value(request, "expr", "T(java.lang.Runtime).getRuntime().exec('id')")));
    registry.add(
        "script-command-stack",
        request ->
            PlaygroundSupport.hook(
              "beforeProcessBuilderStart",
              new Class<?>[] {ProcessBuilder.class, List.class},
              new ProcessBuilder(PlaygroundSupport.value(request, "cmd", "id")),
              List.of("org.codehaus.groovy.runtime.ProcessGroovyMethods")));
    registry.add(
        "command-config-listener",
        request ->
            PlaygroundSupport.hook(
              "beforeProcessBuilderStart",
              new Class<?>[] {ProcessBuilder.class, List.class},
              new ProcessBuilder("sh", "-c", PlaygroundSupport.value(request, "cmd", "touch /tmp/success")),
              List.of("org.apache.solr.core.RunExecutableListener")));
    registry.add(
        "command-solr-cve-2017-12629-runexecutable",
        request ->
            PlaygroundSupport.hook(
              "beforeProcessBuilderStart",
              new Class<?>[] {ProcessBuilder.class, List.class},
              new ProcessBuilder("sh", "-c", PlaygroundSupport.value(request, "cmd", "touch /tmp/success")),
              List.of("org.apache.solr.core.RunExecutableListener")));
    registry.add(
        "command-config-injection",
        request ->
            PlaygroundSupport.hook(
              "beforeProcessBuilderStart",
              new Class<?>[] {ProcessBuilder.class, List.class},
              new ProcessBuilder(
                  "sh",
                  "-c",
                  PlaygroundSupport.value(request, "cmd", "$@|sh"),
                  ".",
                  "echo",
                  "touch",
                  "/tmp/success;/bin/startfsrv.sh"),
              List.of(
                  "java.lang.Runtime",
                  "org.apache.rocketmq.broker.filtersrv.FilterServerUtil",
                  "org.apache.rocketmq.broker.filtersrv.FilterServerManager")));
    registry.add(
        "command-rocketmq-cve-2023-33246-filterserver",
        request ->
            PlaygroundSupport.hook(
              "beforeProcessBuilderStart",
              new Class<?>[] {ProcessBuilder.class, List.class},
              new ProcessBuilder(
                  "sh",
                  "-c",
                  PlaygroundSupport.value(request, "cmd", "$@|sh"),
                  ".",
                  "echo",
                  "touch",
                  "/tmp/success;/bin/startfsrv.sh"),
              List.of(
                  "java.lang.Runtime",
                  "org.apache.rocketmq.broker.filtersrv.FilterServerUtil",
                  "org.apache.rocketmq.broker.filtersrv.FilterServerManager")));
    registry.add(
        "javascript-runtime",
        request ->
            PlaygroundSupport.hook(
              "beforeExpressionEvaluation",
              new Class<?>[] {String.class, Object.class},
              "javascript",
              PlaygroundSupport.value(
                  request,
                  "expr",
                  "function(){return java.lang.Runtime.getRuntime().exec(['sh','-c','id']);}")));
    registry.add(
        "jiffle-runtime",
        request ->
            PlaygroundSupport.hook(
              "beforeExpressionEvaluation",
              new Class<?>[] {String.class, Object.class},
              "jiffle",
              PlaygroundSupport.value(request, "script", PlaygroundPayloads.geoserverJifflePayload())));
    registry.add(
        "jexl-runtime",
        request ->
            PlaygroundSupport.hook(
              "beforeExpressionEvaluation",
              new Class<?>[] {String.class, Object.class},
              "jexl",
              PlaygroundSupport.value(
                  request,
                  "expr",
                  "233.class.forName('java.lang.Runtime').getRuntime().exec('touch /tmp/success')")));
    registry.add(
        "el-runtime",
        request ->
            PlaygroundSupport.hook(
              "beforeExpressionEvaluation",
              new Class<?>[] {String.class, Object.class},
              "el",
              PlaygroundSupport.value(
                  request,
                  "expr",
                  "${''.getClass().forName('java.lang.Runtime').getMethods()[6].invoke(null).exec('id')}")));
    registry.add(
        "eval",
        request ->
            PlaygroundSupport.hook("beforeEval", new Class<?>[] {String.class, String.class}, "eval", "base64_decode($x)"));
    registry.add(
        "loadlib",
        request ->
            PlaygroundSupport.hook(
              "beforeLoadLibrary",
              new Class<?>[] {String.class, String.class, boolean.class},
              "System.load",
              "\\\\server\\share\\evil.dll",
              true));
    registry.add(
        "response",
        request ->
            PlaygroundSupport.hook(
              "beforeResponseDataLeak",
              new Class<?>[] {String.class, String.class},
              "application/json",
              "{\"phone\":\"13800138000\"}"));
    registry.add(
        "xss-echo",
        request ->
            PlaygroundSupport.hook(
              "beforeXssEcho",
              new Class<?>[] {String.class},
              "hello " + PlaygroundSupport.value(request, "q", "weekly")));
    registry.add(
        "webshell-eval",
        request ->
            PlaygroundSupport.hook(
              "beforeWebshellEval",
              new Class<?>[] {String.class, String.class},
              "assert",
              PlaygroundSupport.value(request, "code", "system('id')")));
    registry.add(
        "webshell-command",
        request ->
            PlaygroundSupport.hook(
              "beforeWebshellCommand",
              new Class<?>[] {String.class},
              PlaygroundSupport.value(request, "cmd", "sh -c id")));
    registry.add(
        "webshell-file",
        request ->
            PlaygroundSupport.hook(
              "beforeWebshellFileWrite",
              new Class<?>[] {String.class, String.class},
              PlaygroundSupport.value(request, "file", "shell.jsp"),
              PlaygroundSupport.value(request, "content", "<% out.println(1); %>")));
    registry.add(
        "webshell-callable",
        request ->
            PlaygroundSupport.hook("beforeWebshellCallable", new Class<?>[] {String.class}, "system"));
    registry.add(
        "webshell-ld",
        request ->
            PlaygroundSupport.hook(
              "beforeWebshellLdPreload",
              new Class<?>[] {String.class, String.class},
              "LD_PRELOAD",
              "/tmp/evil.so"));
  }
}

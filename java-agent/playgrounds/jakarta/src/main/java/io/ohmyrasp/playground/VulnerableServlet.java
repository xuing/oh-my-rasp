package io.ohmyrasp.playground;

import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.MultipartConfig;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

@WebServlet(
    name = "VulnerableServlet",
    urlPatterns = {
      "/rasp/*",
      "/druid/*",
      "/geoserver/*",
      "/wls-wsat/*",
      "/uddiexplorer/*",
      "/ws_utc/*",
      "/api/*",
      "/fileserver/*",
      "/jars/*",
      "/dataSetParam/*",
      "/dataease/*",
      "/nacos/*",
      "/solr/*",
      "/fastjson",
      "/jmreport/*",
      "/h2-console/*",
      "/cas/*",
      "/hello/*",
      "/neo4j-shell/*",
      "/admin/message.jsp",
      "/invoker/*",
      "/jbossmq-httpil/*",
      "/flex2gateway/*",
      "/CFIDE/*",
      "/cf_scripts/*",
      "*.action",
      "/exploit",
      "/graphql",
      "/gremlin",
      "/gs-guide-websocket/*",
      "/onlinePreview",
      "/test",
      "/"
    })
@MultipartConfig
public final class VulnerableServlet extends HttpServlet {
  @FunctionalInterface
  private interface RouteHandler {
    String handle(HttpServletRequest request) throws Exception;
  }

  private record RouteKey(String servletPath, String pathInfo) {}

  private static final Map<RouteKey, RouteHandler> SCOPED_ROUTES =
      Map.ofEntries(
          Map.entry(
              new RouteKey("/flex2gateway", "/amf"),
              PlaygroundFrameworkEndpoints::coldfusionAmfDeserialize),
          Map.entry(
              new RouteKey("/geoserver", "/wms"),
              PlaygroundPlatformEndpoints::geoserverWmsJiffle),
          Map.entry(
              new RouteKey("/wls-wsat", "/CoordinatorPortType"),
              PlaygroundFrameworkEndpoints::weblogicWorkContextXmlDecoder),
          Map.entry(
              new RouteKey("/uddiexplorer", "/SearchPublicRegistries.jsp"),
              PlaygroundFrameworkEndpoints::weblogicUddiExplorerSsrf),
          Map.entry(
              new RouteKey("/CFIDE", "/administrator/enter.cfm"),
              req -> "coldfusion-locale=" + PlaygroundSupport.value(req, "locale", "en")),
          Map.entry(
              new RouteKey("/CFIDE", "/adminapi/accessmanager.cfc"),
              PlaygroundFrameworkEndpoints::coldfusionWddxAccessManager),
          Map.entry(
              new RouteKey(
                  "/cf_scripts", "/scripts/ajax/ckeditor/plugins/filemanager/iedit.cfc"),
              req -> "coldfusion-iedit=" + PlaygroundSupport.value(req, "_variables", "")),
          Map.entry(
              new RouteKey("/dataease", "/de2api/datasource/types"),
              req -> "{\"code\":0,\"data\":[\"folder\",\"API\",\"Excel\",\"mysql\",\"h2\"]}"),
          Map.entry(
              new RouteKey("/api", "/jsonws/invoke"),
              req -> "liferay-jsonws=" + PlaygroundSupport.value(req, "cmd", "")),
          Map.entry(
              new RouteKey("/api", "/geojson"),
              PlaygroundPlatformEndpoints::metabaseGeojson),
          Map.entry(
              new RouteKey("/api", "/setup/validate"),
              PlaygroundPlatformEndpoints::metabaseSetupValidate),
          Map.entry(
              new RouteKey("/dataSetParam", "/verification"),
              PlaygroundPlatformEndpoints::ajReportDataSetParamVerification),
          Map.entry(
              new RouteKey("/dataSetParam", "/verification/"),
              PlaygroundPlatformEndpoints::ajReportDataSetParamVerification),
          Map.entry(
              new RouteKey("/dataSetParam", "/verification;swagger-ui"),
              PlaygroundPlatformEndpoints::ajReportDataSetParamVerification),
          Map.entry(
              new RouteKey("/dataSetParam", "/verification;swagger-ui/"),
              PlaygroundPlatformEndpoints::ajReportDataSetParamVerification),
          Map.entry(new RouteKey("/api", "/openwire"), req -> "OpenWire type declared"),
          Map.entry(
              new RouteKey("/api", "/rest_j/v1/data-source-manager/op/connect/json"),
              PlaygroundPlatformEndpoints::linkisDatasourceConnect),
          Map.entry(
              new RouteKey("/nacos", "/v1/cs/ops/derby"),
              PlaygroundPlatformEndpoints::nacosDerbyOps),
          Map.entry(
              new RouteKey("/nacos", "/v1/auth/users"),
              PlaygroundPlatformEndpoints::nacosAuthUsers),
          Map.entry(
              new RouteKey("/solr", "/admin/cores"),
              PlaygroundPlatformEndpoints::solrAdminCores),
          Map.entry(
              new RouteKey("/jmreport", "/queryFieldBySql"),
              PlaygroundPlatformEndpoints::jimuReportQueryFieldBySql),
          Map.entry(
              new RouteKey("/druid", "/indexer/v1/sampler"),
              PlaygroundPlatformEndpoints::druidKafkaSamplerJaas),
          Map.entry(new RouteKey("/cas", "/login"), PlaygroundFrameworkEndpoints::casLogin),
          Map.entry(
              new RouteKey("/neo4j-shell", "/setSessionVariable"),
              PlaygroundPlatformEndpoints::neo4jShellSetSessionVariable),
          Map.entry(
              new RouteKey("/invoker", "/readonly"),
              req -> PlaygroundFrameworkEndpoints.jbossHttpObjectStream(req, "ReadOnlyAccessFilter")),
          Map.entry(
              new RouteKey("/invoker", "/JMXInvokerServlet"),
              req -> PlaygroundFrameworkEndpoints.jbossHttpObjectStream(req, "JMXInvokerServlet")),
          Map.entry(
              new RouteKey("/jbossmq-httpil", "/HTTPServerILServlet"),
              req -> PlaygroundFrameworkEndpoints.jbossHttpObjectStream(req, "HTTPServerILServlet")),
          Map.entry(
              new RouteKey("/h2-console", "/login.do"),
              PlaygroundPlatformEndpoints::h2ConsoleLogin),
          Map.entry(
              new RouteKey("/h2-console", "/query.do"),
              PlaygroundPlatformEndpoints::h2ConsoleQuery),
          Map.entry(
              new RouteKey("/ws_utc", "/resources/setting/keystore"),
              PlaygroundFrameworkEndpoints::weblogicWsUtcKeystoreUpload),
          Map.entry(
              new RouteKey("/jars", "/upload"), PlaygroundPlatformEndpoints::flinkJarUpload),
          Map.entry(
              new RouteKey("/api", "/jolokia"),
              PlaygroundFrameworkEndpoints::activemqJolokiaMBeanInvoke),
          Map.entry(
              new RouteKey("/api", "/jolokia/"),
              PlaygroundFrameworkEndpoints::activemqJolokiaMBeanInvoke));

  @Override
  protected void doGet(HttpServletRequest request, HttpServletResponse response)
      throws ServletException, IOException {
    response.setCharacterEncoding(StandardCharsets.UTF_8.name());
    response.setHeader("Access-Control-Allow-Origin", "*");
    response.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    response.setHeader("Access-Control-Allow-Headers", "Content-Type, User-Agent");
    response.setContentType("text/plain");
    String action = resolveAction(request);
    boolean agentRequestEntered = false;
    try {
      if (!action.equals("/blocked")) {
        agentRequestEntered = PlaygroundSupport.enterAgentRequest(request, response);
      }
      String result = dispatch(request, action);
      request.getParameterMap(); // As the real products do.
      if (action.equals("/") || action.equals("/ui") || action.equals("/blocked")) {
        response.setContentType("text/html");
      } else if (action.equals("/cases")
          || action.equals("/environments")
          || action.equals("/labs")) {
        response.setContentType("application/json");
      }
      try (PrintWriter writer = response.getWriter()) {
        writer.println(result);
      }
    } catch (Exception e) {
      if (PlaygroundSupport.isOhMyRaspBlock(e)) {
        return;
      }
      response.setStatus(500);
      try (PrintWriter writer = response.getWriter()) {
        writer.println(e.getClass().getName() + ": " + e.getMessage());
      }
    } finally {
      if (agentRequestEntered) {
        PlaygroundSupport.exitAgentRequest();
      }
    }
  }

  private static String dispatch(HttpServletRequest request, String action) throws Exception {
    RouteHandler scoped = SCOPED_ROUTES.get(new RouteKey(request.getServletPath(), action));
    if (scoped != null) {
      return scoped.handle(request);
    }
    return switch (action) {
      case "/", "/ui" ->
          PlaygroundPages.renderUi(
              PlaygroundPayloads.testCasesJson(), PlaygroundPayloads.environmentsJson());
      case "/blocked" ->
          PlaygroundPages.renderBlocked(
              PlaygroundSupport.value(request, "hook", ""),
              PlaygroundSupport.value(request, "algorithm", ""),
              PlaygroundSupport.value(request, "message", ""));
      case "/cases" -> PlaygroundPayloads.testCasesJson();
      case "/environments" -> PlaygroundPayloads.environmentsJson();
      case "/labs" -> LabCatalog.json();
      case "/health" -> "ok";
      case "/request" -> "request inspected";
      case "/command" -> PlaygroundCoreSinks.runCommand(request);
      case "/command/common" ->
          PlaygroundCoreSinks.runCommandLiteral(List.of("echo", "example: cat /etc/passwd"));
      case "/command/error" ->
          PlaygroundCoreSinks.runCommandLiteral(List.of("sh", "-c", "echo 'unterminated"));
      case "/command/dnslog" ->
          PlaygroundCoreSinks.runCommandLiteral(
              List.of("echo", "curl http://probe.dnslog.cn/a"));
      case "/command/reflect" -> PlaygroundCoreSinks.runCommandReflect();
      case "/file/read" -> PlaygroundCoreSinks.readFile(request);
      case "/file/read-sensitive" -> PlaygroundCoreSinks.readFilePath(Path.of("/etc/passwd"));
      case "/file/read-outside" -> PlaygroundCoreSinks.readFilePath(Path.of("/etc/hosts"));
      case "/weblogic-file-read" ->
          PlaygroundFrameworkEndpoints.weblogicWeakPasswordFileRead(request);
      case "/file/write" -> PlaygroundCoreSinks.writeFile(request);
      case "/file/write-reflect" -> PlaygroundCoreSinks.writeFileReflect();
      case "/archive" -> PlaygroundCoreSinks.extractArchive(request);
      case "/onlinePreview" -> PlaygroundPlatformEndpoints.kkFileViewOnlinePreview(request);
      case "/file/delete" -> PlaygroundCoreSinks.deleteFile();
      case "/directory" -> PlaygroundCoreSinks.listDirectory(request);
      case "/directory/root" -> PlaygroundCoreSinks.listDirectoryPath("/root");
      case "/ssrf" -> PlaygroundCoreSinks.outboundUrl(request);
      case "/dns" -> PlaygroundCoreSinks.dnsLookup(request);
      case "/jndi" -> PlaygroundCoreSinks.jndiLookup(request);
      case "/jaas/config" -> PlaygroundCoreSinks.jaasConfig(request);
      case "/classloader/url" -> PlaygroundCoreSinks.remoteUrlClassLoader(request);
      case "/classloader/rmi-codebase" -> PlaygroundCoreSinks.rmiClassLoaderCodebase();
      case "/spring/config" -> PlaygroundCoreSinks.loadSpringConfig(request);
      case "/spring-cloud-gateway-route" ->
          PlaygroundFrameworkEndpoints.springCloudGatewayRouteConfig(request);
      case "/spring-messaging-stomp-selector" ->
          PlaygroundFrameworkEndpoints.springMessagingSockJs(request);
      case "/spring-data-rest-json-patch" ->
          PlaygroundFrameworkEndpoints.springDataRestJsonPatch(request);
      case "/confluence-macro-preview" ->
          PlaygroundPlatformEndpoints.confluenceMacroPreview(request);
      case "/metersphere-testcase-list" ->
          PlaygroundPlatformEndpoints.meterSphereTestCaseList(request);
      case "/metersphere-plugin-add" -> PlaygroundPlatformEndpoints.meterSpherePluginAdd(request);
      case "/xxl-job-run" -> PlaygroundPlatformEndpoints.xxlJobRun(request);
      case "/xxl-job-hessian-api" -> PlaygroundPlatformEndpoints.xxlJobHessianApi(request);
      case "/ofbiz-xmlrpc" -> PlaygroundPlatformEndpoints.ofbizXmlRpc(request);
      case "/dataease-datasource-validate" ->
          PlaygroundPlatformEndpoints.dataEaseDatasourceValidate(request);
      case "/dataease-user-info" -> PlaygroundPlatformEndpoints.dataEaseUserInfo(request);
      case "/ofbiz-program-export" -> PlaygroundPlatformEndpoints.ofbizProgramExport(request);
      case "/struts-xml-rest" -> PlaygroundFrameworkEndpoints.strutsXmlRest(request);
      case "/activemq-object-message-browse" ->
          PlaygroundFrameworkEndpoints.activeMqObjectMessageBrowse(request);
      case "/jenkins-cli-signed-object" ->
          PlaygroundPlatformEndpoints.jenkinsCliSignedObject(request);
      case "/tomcat-session-deserialize" ->
          PlaygroundFrameworkEndpoints.tomcatSessionDeserialize(request);
      case "/jmx/invoke" -> PlaygroundCoreSinks.invokeJmxRemoteConfig(request);
      case "/jmx/write" -> PlaygroundCoreSinks.invokeJmxScriptWrite(request);
      case "/sql" -> PlaygroundCoreSinks.sqlQuery(request);
      case "/h2/sql" -> PlaygroundCoreSinks.h2Sql(request);
      case "/h2/jdbc-init" -> PlaygroundCoreSinks.h2JdbcInit(request);
      case "/jdbc/mysql" -> PlaygroundCoreSinks.mysqlJdbcUrl(request);
      case "/deserialize" -> PlaygroundCoreSinks.deserialize();
      case "/deserialize/polymorphic" -> PlaygroundCoreSinks.polymorphicType(request);
      case "/dubbo-http-invoker" -> PlaygroundFrameworkEndpoints.dubboHttpInvoker(request);
      case "/gremlin" -> PlaygroundPlatformEndpoints.hugeGraphGremlin(request);
      case "/jira-contact-administrators" ->
          PlaygroundPlatformEndpoints.jiraContactAdministrators(request);
      case "/xml/decoder" -> PlaygroundCoreSinks.xmlDecoderRuntime(request);
      case "/xml/decoder-webshell" -> PlaygroundCoreSinks.xmlDecoderWebshell(request);
      case "/cxf-aegis-test" -> PlaygroundFrameworkEndpoints.cxfAegisXopAttachment(request);
      case "/spel" -> PlaygroundCoreSinks.evaluateSpel(request);
      case "/script/jsr223" -> PlaygroundCoreSinks.evaluateJsr223(request);
      case "/xpath" -> PlaygroundCoreSinks.evaluateXPath(request);
      case "/jxpath" -> PlaygroundCoreSinks.evaluateJXPath(request);
      case "/java/compile" -> PlaygroundCoreSinks.compileJavaSource(request);
      case "/template/velocity" -> PlaygroundCoreSinks.renderVelocity(request);
      case "/spark-rest-submission" -> PlaygroundPlatformEndpoints.sparkRestSubmission(request);
      case "/xxe" -> PlaygroundCoreSinks.parseXxe(request);
      case "/struts-action" -> PlaygroundFrameworkEndpoints.strutsAction(request);
      case "/fastjson" -> PlaygroundFrameworkEndpoints.fastjsonParse(request);
      case "/exploit" -> PlaygroundFrameworkEndpoints.jacksonExploit(request);
      case "/graphql" -> PlaygroundPlatformEndpoints.skyWalkingGraphql(request);
      case "/context.json" -> PlaygroundPlatformEndpoints.unomiContext(request);
      default -> {
        if ("/fileserver".equals(request.getServletPath())) {
          yield PlaygroundFrameworkEndpoints.activemqFileserver(request);
        }
        if (action.startsWith("/policy/")) {
          yield PlaygroundPolicyTriggers.trigger(action.substring("/policy/".length()), request);
        }
        yield "unknown action: " + action;
      }
    };
  }

  private static String resolveAction(HttpServletRequest request) {
    String servletPath = request.getServletPath();
    if ("/test".equals(servletPath)) {
      return "/cxf-aegis-test";
    }
    if ("/onlinePreview".equals(servletPath)
        || "/fastjson".equals(servletPath)
        || "/exploit".equals(servletPath)
        || "/graphql".equals(servletPath)
        || "/gremlin".equals(servletPath)) {
      return servletPath;
    }
    if (PlaygroundPlatformEndpoints.jiraContactAdministratorsRequest(request)) {
      return "/jira-contact-administrators";
    }
    if (PlaygroundFrameworkEndpoints.weblogicWeakPasswordFileReadRequest(request)) {
      return "/weblogic-file-read";
    }
    if (PlaygroundFrameworkEndpoints.dubboHttpInvokerRequest(request)) {
      return "/dubbo-http-invoker";
    }
    if (PlaygroundPlatformEndpoints.sparkRestSubmissionRequest(request)) {
      return "/spark-rest-submission";
    }
    if (servletPath.endsWith(".action")) {
      return "/struts-action";
    }
    if (PlaygroundFrameworkEndpoints.springCloudGatewayRouteRequest(request)) {
      return "/spring-cloud-gateway-route";
    }
    if (PlaygroundFrameworkEndpoints.springMessagingSockJsRequest(request)) {
      return "/spring-messaging-stomp-selector";
    }
    if (PlaygroundFrameworkEndpoints.springDataRestJsonPatchRequest(request)) {
      return "/spring-data-rest-json-patch";
    }
    if (PlaygroundPlatformEndpoints.confluenceMacroPreviewRequest(request)) {
      return "/confluence-macro-preview";
    }
    if (PlaygroundPlatformEndpoints.meterSphereTestCaseListRequest(request)) {
      return "/metersphere-testcase-list";
    }
    if (PlaygroundPlatformEndpoints.meterSpherePluginAddRequest(request)) {
      return "/metersphere-plugin-add";
    }
    if (PlaygroundPlatformEndpoints.xxlJobRunRequest(request)) {
      return "/xxl-job-run";
    }
    if (PlaygroundPlatformEndpoints.xxlJobHessianApiRequest(request)) {
      return "/xxl-job-hessian-api";
    }
    if (PlaygroundPlatformEndpoints.ofbizXmlRpcRequest(request)) {
      return "/ofbiz-xmlrpc";
    }
    if (PlaygroundPlatformEndpoints.dataEaseDatasourceValidateRequest(request)) {
      return "/dataease-datasource-validate";
    }
    if (PlaygroundPlatformEndpoints.dataEaseUserInfoRequest(request)) {
      return "/dataease-user-info";
    }
    if (PlaygroundPlatformEndpoints.ofbizProgramExportRequest(request)) {
      return "/ofbiz-program-export";
    }
    if (PlaygroundFrameworkEndpoints.strutsXmlRestRequest(request)) {
      return "/struts-xml-rest";
    }
    if (PlaygroundFrameworkEndpoints.activeMqObjectMessageBrowseRequest(request)) {
      return "/activemq-object-message-browse";
    }
    if (PlaygroundPlatformEndpoints.jenkinsCliSignedObjectRequest(request)) {
      return "/jenkins-cli-signed-object";
    }
    if (PlaygroundFrameworkEndpoints.tomcatSessionDeserializeRequest(request)) {
      return "/tomcat-session-deserialize";
    }
    if (PlaygroundPlatformEndpoints.unomiContextRequest(request)) {
      return "/context.json";
    }
    return request.getPathInfo() == null ? "/ui" : request.getPathInfo();
  }

  @Override
  protected void doPost(HttpServletRequest request, HttpServletResponse response)
      throws ServletException, IOException {
    doGet(request, response);
  }

  @Override
  protected void service(HttpServletRequest request, HttpServletResponse response)
      throws ServletException, IOException {
    String method = request.getMethod();
    if (PlaygroundFrameworkEndpoints.springDataRestJsonPatchRequest(request)
        && "PATCH".equalsIgnoreCase(method)) {
      doGet(request, response);
      return;
    }
    if (PlaygroundFrameworkEndpoints.tomcatDefaultServletPutRequest(request)
        && "PUT".equalsIgnoreCase(method)) {
      doGet(request, response);
      return;
    }
    if ("/fileserver".equals(request.getServletPath())
        && ("MOVE".equalsIgnoreCase(method)
            || "COPY".equalsIgnoreCase(method)
            || "PUT".equalsIgnoreCase(method))) {
      doGet(request, response);
      return;
    }
    super.service(request, response);
  }

  @Override
  protected void doOptions(HttpServletRequest request, HttpServletResponse response) {
    response.setHeader("Access-Control-Allow-Origin", "*");
    response.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    response.setHeader("Access-Control-Allow-Headers", "Content-Type, User-Agent");
    response.setStatus(204);
  }
}

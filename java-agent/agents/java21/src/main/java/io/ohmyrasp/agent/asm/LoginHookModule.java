package io.ohmyrasp.agent.asm;

import java.util.List;

/** Logins of servers that serve more than servlets, where each knows the connection of the one whom it let in, and of one that keeps him to itself. */
final class LoginHookModule extends HookTable {
  LoginHookModule() {
    // Every way of proving who one is ends there.
    after("io/undertow/security/impl/AbstractSecurityContext.authenticationComplete(Lio/undertow/security/idm/Account;Ljava/lang/String;ZZ)V",
        "afterUndertowLogin(Ljava/lang/Object;Ljava/lang/Object;)V", new Field("exchange", "Lio/undertow/server/HttpServerExchange;"), 0);
    // The thread that has just read a message calls these with it.
    before("org/jboss/remoting3/remote/RemoteConnectionChannel.handleMessageData(Lorg/xnio/Pooled;)V", "beforeRemotingMessage(Ljava/lang/Object;)V", THIS);
    before("org/neo4j/bolt/protocol/common/handler/RequestHandler.channelRead0", "beforeNeo4jMessage(Ljava/lang/Object;)V", new Field("connection", "Lorg/neo4j/bolt/protocol/common/connector/connection/Connection;"));
    // For the command line and for the REST interface. It throws when it refuses somebody.
    after("com/sun/enterprise/admin/util/GenericAdminAuthenticator.loginAsAdmin(Lorg/glassfish/grizzly/http/server/Request;Ljava/lang/String;)Ljavax/security/auth/Subject;",
        "afterGlassFishLogin(Ljava/lang/Object;Ljava/lang/Object;)V", RESULT, 0);
    // It compares the name and the password that each request brings.
    after("io/kestra/webserver/services/BasicAuthService.isAuthenticated(Lio/micronaut/http/HttpRequest;)Z", "afterKestraLogin(ZLjava/lang/Object;)V", RESULT, 0);
    // Whoever proved who he is ends there, and so does each user for whom Elasticsearch does something of its own.
    after("org/elasticsearch/xpack/core/security/authc/support/AuthenticationContextSerializer.writeToContext", "afterElasticsearchLogin(Ljava/lang/Object;Ljava/lang/Object;)V", 0, 1);
    // The API of Camunda compares the name and the password of each request. It has servlets but says nothing in the request, and gives an answer for somebody it refuses, too.
    after("org/camunda/bpm/engine/rest/security/auth/impl/HttpBasicAuthenticationProvider.extractAuthenticatedUser", "afterCamundaLogin(Ljava/lang/Object;)V", RESULT);
    // The servlets of Mirth Connect ask for whoever is in the session or proves himself with this request. It throws when there is nobody.
    after("com/mirth/connect/server/api/MirthServlet.initLogin()V", "afterMirthLogin()V");
    // Every call of CloudBeaver's API looks there for the session of its request, before it checks whether that may do this.
    after("io/cloudbeaver/service/WebServiceBindingBase.findWebSession", "afterCloudBeaverLogin(Ljava/lang/Object;)V", RESULT);
    // A filter of a program on JAX-RS that has looked for the key or the token of a request says here for whom that is.
    for (String request : List.of("org/glassfish/jersey/server/ContainerRequest", "org/apache/cxf/jaxrs/impl/ContainerRequestContextImpl", "*/PreMatchContainerRequestContext", "org/jboss/resteasy/reactive/server/jaxrs/ContainerRequestContextImpl")) {
      before(request + ".setSecurityContext", "beforeSecurityContext(Ljava/lang/Object;)V", 0);
    }
    // Dependency-Track 4 does not do that. The filter returns as well when a browser only asks what the API takes, and then it looked for nobody.
    after("alpine/server/filters/AuthenticationFilter.filter", "afterDependencyTrackLogin(Ljava/lang/Object;)V", 0);
  }
}

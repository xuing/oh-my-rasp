package io.ohmyrasp.agent.asm;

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
    // The APIs of Dependency-Track and openHAB have a filter of their own on JAX-RS that looks for the key or the token of each request. It returns as well when it let a guest pass.
    after("alpine/server/filters/AuthenticationFilter.filter", "afterApiLogin(Ljava/lang/Object;)V", 0);
    after("org/openhab/core/io/rest/auth/*.filter", "afterApiLogin(Ljava/lang/Object;)V", 0);
  }
}

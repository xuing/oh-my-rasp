package io.ohmyrasp.agent.asm;

import java.util.List;
import java.util.Set;
import org.objectweb.asm.MethodVisitor;

/**
 * What is asked of a database, a directory or a document, and where a connection to a database begins. A driver, a pool of
 * connections or a manager of entities is known by the methods that the standard asks for, whatever its classes are
 * called. Other libraries have a line for the method that is given the text of a question.
 */
final class QueryHookModule extends HookTable {
  private static final List<String> TYPES = List.of("java/sql/Connection", "java/sql/Statement", "java/sql/PreparedStatement", "java/sql/CallableStatement");
  private static final List<String> METHODS = List.of("executeQuery(Ljava/lang/String;)Ljava/sql/ResultSet;",
      "prepareStatement(Ljava/lang/String;)Ljava/sql/PreparedStatement;", "prepareCall(Ljava/lang/String;)Ljava/sql/CallableStatement;");
  private static final Set<String> TAKE_SQL = Set.of("prepareStatement", "prepareCall", "execute", "executeQuery", "executeUpdate", "executeLargeUpdate", "addBatch");
  private static final String DATABASE = "beforeDatabase(Ljava/lang/String;Ljava/util/Properties;)V";
  private static final String CONNECT = "connect(Ljava/lang/String;Ljava/util/Properties;)Ljava/sql/Connection;";

  QueryHookModule() {
    // The first word is the language that the core reads the text as. JPQL, HQL and CQL have the values of SQL. The values and
    // comments of Cypher are those of a programming language. XQuery is XPath with more words.
    given("beforeQuery(Ljava/lang/String;Ljava/lang/Object;)V", """
        LDAP       com/sun/jndi/ldap/LdapClient                                     LAST    search
        LDAP       com/unboundid/ldap/sdk/Filter                                    FIRST   create
        LDAP       org/apache/directory/api/ldap/model/filter/FilterParser          FIRST   parse
        LDAP       org/apache/directory/api/ldap/model/message/SearchRequestImpl    FIRST   setFilter
        LDAP       org/ldaptive/filter/FilterParser                                 FIRST   parse
        XPATH      com/sun/org/apache/xpath/internal/jaxp/XPath*                    FIRST   evaluate evaluateExpression compile
        XPATH      com/sun/org/apache/xpath/internal/domapi/XPathEvaluatorImpl      FIRST   createExpression
        XPATH      org/apache/xpath/jaxp/XPath*                                     FIRST   evaluate compile
        XPATH      org/apache/xpath/XPathAPI                                        FIRST   eval
        XPATH      org/apache/xpath/CachedXPathAPI                                  FIRST   eval
        XPATH      org/jaxen/BaseXPath                                              FIRST   <init>
        XPATH      net/sf/saxon/xpath/XPathEvaluator                                FIRST   compile evaluate
        XPATH      net/sf/saxon/sxpath/XPathEvaluator                               FIRST   createExpression
        XPATH      net/sf/saxon/query/StaticQueryContext                            FIRST   compileQuery
        SQL        org/hibernate/internal/AbstractSharedSessionContract             FIRST   createQuery createSelectionQuery createMutationQuery
        SQL        org/hibernate/internal/AbstractSessionImpl                       FIRST   createQuery
        SQL        org/hibernate/impl/AbstractSessionImpl                           FIRST   createQuery
        SQL        com/datastax/driver/core/SimpleStatement                         FIRST   <init>
        SQL        com/datastax/driver/core/AbstractSession                         FIRST   prepare prepareAsync
        SQL        com/datastax/oss/driver/internal/core/cql/DefaultSimpleStatement FIRST   <init>
        EXPRESSION org/neo4j/driver/Query                                           FIRST   <init>
        EXPRESSION org/neo4j/driver/v1/Statement                                    FIRST   <init>
        """);
    // The data sources of these two go past the method that the standard has for a driver.
    var url = new Argument("String", false);
    var properties = new Argument("Properties", false);
    before("org/h2/jdbc/JdbcConnection.<init>", DATABASE, url, properties);
    before("*/jdbc/InternalDriver.connect(Ljava/lang/String;Ljava/util/Properties;I)Ljava/sql/Connection;", DATABASE, url, properties);
  }

  @Override
  public boolean concerns(ClassShape type) {
    return super.concerns(type) || type.declares(CONNECT) || speaksSql(type) || managesEntities(type);
  }

  /** Whether the class is a manager of entities as JPA wants one, under the name that JPA had first or the one it has now. */
  private static boolean managesEntities(ClassShape type) {
    return type.declares("createQuery(Ljava/lang/String;)Ljavax/persistence/Query;") || type.declares("createQuery(Ljava/lang/String;)Ljakarta/persistence/Query;");
  }

  private static boolean speaksSql(ClassShape type) {
    for (String each : METHODS) if (type.declares(each)) return true;
    for (String each : TYPES) if (type.isA(each)) return true;
    return false;
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    visitor = super.add(method, visitor);
    if (!method.hasCode() || method.isStatic()) return visitor;
    // A bridge only calls the method that has the same name and a more exact result.
    if (method.name().equals("createQuery") && method.descriptor().startsWith("(Ljava/lang/String;") && !method.isBridge() && managesEntities(method.type())) {
      return new EntryAdvice(method, visitor) {
        @Override
        protected void onMethodEnter() {
          push("SQL");
          loadArg(0);
          invokeHook("beforeQuery(Ljava/lang/String;Ljava/lang/Object;)V");
        }
      };
    }
    boolean connects = method.signature().equals(CONNECT);
    if (!connects && !(TAKE_SQL.contains(method.name()) && method.descriptor().startsWith("(Ljava/lang/String;") && speaksSql(method.type()))) return visitor;
    return new EntryAdvice(method, visitor) {
      @Override
      protected void onMethodEnter() {
        if (!connects) loadThis();
        loadArg(0);
        if (connects) loadArg(1);
        invokeHook(connects ? DATABASE : "beforeSql(Ljava/lang/Object;Ljava/lang/String;)V");
      }
    };
  }
}

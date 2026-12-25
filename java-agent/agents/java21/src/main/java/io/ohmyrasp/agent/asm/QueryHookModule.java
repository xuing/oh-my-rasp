package io.ohmyrasp.agent.asm;

import java.util.List;
import java.util.Set;
import org.objectweb.asm.MethodVisitor;

/**
 * What is sent to a database, and where a connection to one begins. A driver or a pool of connections is known by the
 * methods that the standard asks for, whatever its classes are called.
 */
final class QueryHookModule implements HookModule {
  private static final List<String> TYPES = List.of("java/sql/Connection", "java/sql/Statement", "java/sql/PreparedStatement", "java/sql/CallableStatement");
  private static final List<String> METHODS = List.of("executeQuery(Ljava/lang/String;)Ljava/sql/ResultSet;",
      "prepareStatement(Ljava/lang/String;)Ljava/sql/PreparedStatement;", "prepareCall(Ljava/lang/String;)Ljava/sql/CallableStatement;");
  private static final Set<String> TAKE_SQL = Set.of("prepareStatement", "prepareCall", "execute", "executeQuery", "executeUpdate", "executeLargeUpdate", "addBatch");
  private static final String CONNECT = "connect(Ljava/lang/String;Ljava/util/Properties;)Ljava/sql/Connection;";

  @Override
  public boolean concerns(ClassShape type) {
    return type.declares(CONNECT) || speaksSql(type);
  }

  private static boolean speaksSql(ClassShape type) {
    for (String each : METHODS) if (type.declares(each)) return true;
    for (String each : TYPES) if (type.isA(each)) return true;
    return false;
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    if (!method.hasCode() || method.isStatic()) return visitor;
    boolean connects = method.signature().equals(CONNECT);
    if (!connects && !(TAKE_SQL.contains(method.name()) && method.descriptor().startsWith("(Ljava/lang/String;") && speaksSql(method.type()))) return visitor;
    return new EntryAdvice(method, visitor) {
      @Override
      protected void onMethodEnter() {
        if (!connects) loadThis();
        loadArg(0);
        if (connects) loadArg(1);
        invokeHook(connects ? "beforeDatabase(Ljava/lang/String;Ljava/util/Properties;)V" : "beforeSql(Ljava/lang/Object;Ljava/lang/String;)V");
      }
    };
  }
}

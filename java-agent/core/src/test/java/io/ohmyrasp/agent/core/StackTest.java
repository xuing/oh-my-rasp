package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.assign;
import static io.ohmyrasp.agent.core.Seen.connect;
import static io.ohmyrasp.agent.core.Seen.create;
import static io.ohmyrasp.agent.core.Seen.database;
import static io.ohmyrasp.agent.core.Seen.include;
import static io.ohmyrasp.agent.core.Seen.load;
import static io.ohmyrasp.agent.core.Seen.loadLibrary;
import static io.ohmyrasp.agent.core.Seen.read;
import static io.ohmyrasp.agent.core.Seen.resolve;
import static io.ohmyrasp.agent.core.Seen.sql;
import static io.ohmyrasp.agent.core.Seen.start;
import static io.ohmyrasp.agent.core.Seen.template;
import static io.ohmyrasp.agent.core.Seen.write;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** The code on the stack holds the names of the methods that it calls, unless something else told it which. */
class StackTest {

  /** An expression or a stream of objects chose the method, and no code did. */
  private static Seen chosen(Seen operation, String method) {
    return operation.through("jdk " + method, "!file ognl.OgnlRuntime.invokeMethodInsideSandbox", "!file ognl.OgnlRuntime.invokeMethod");
  }

  @Test
  void dataMayNotSetOffWhatRunsCode() {
    chosen(start("id"), "java.lang.Runtime.exec").isBlocked(Choice.START_PROGRAM);
    chosen(loadLibrary("/tmp/a.so"), "java.lang.System.load").isBlocked(Choice.LOAD_CODE);
    chosen(load("http://example.com/a.jar"), "java.net.URLClassLoader.newInstance").isBlocked(Choice.LOAD_CODE);
    chosen(database("jdbc:h2:mem:t;INIT=RUNSCRIPT FROM '/tmp/a.sql'"), "java.sql.DriverManager.getConnection").isBlocked(Choice.LOAD_CODE);
    chosen(create("javax.script.ScriptEngineManager"), "java.beans.Beans.instantiate").isBlocked(Choice.CREATE_TYPE);
    chosen(assign("user.name"), "java.lang.reflect.Method.invoke").isBlocked(Choice.CHANGE_SETTINGS);
    chosen(write("/srv/shop/a.jsp"), "java.nio.file.Files.writeString").isBlocked(Choice.WRITE_RUNNABLE);
  }

  /** That is what documents and templates are for. */
  @Test
  void dataMaySetOffWhatReadsAndAsks() {
    chosen(read("/srv/shop/news.txt"), "java.nio.file.Files.readString").isAllowed();
    chosen(connect("http://localhost:9200/_cat"), "java.net.URL.openStream").isAllowed();
    chosen(include("/srv/shop/users.xml", null), "javax.xml.parsers.DocumentBuilder.parse").isAllowed();
    chosen(load("/srv/shop/lib/a.jar"), "java.net.URLClassLoader.newInstance").isAllowed();
    chosen(database("jdbc:h2:mem:t"), "java.sql.DriverManager.getConnection").isAllowed();
    chosen(sql("select 1"), "java.sql.Statement.executeQuery").isAllowed();
    chosen(template("Hello ${user.name}"), "javax.script.ScriptEngine.eval").isAllowed();
  }

  /** The best known chain of all makes a map look up a name, and its author waits for that. */
  @Test
  void aLookupThatAStreamOfObjectsAsksForIsAKnownAttack() {
    chosen(resolve("x1.oast.fun"), "java.net.InetAddress.getByName").isBlocked(Choice.KNOWN_ATTACK);
    chosen(resolve("mail.example.com"), "java.net.InetAddress.getByName").isAllowed();
  }

  /** Java does that when a class is used for the first time, and no code can name it. */
  @Test
  void whatAClassDoesWhileItIsLoadedIsNobodysChoice() {
    var library = new Frame("java.lang.System", "loadLibrary", Frame.Kind.PLATFORM);
    var initializer = new Frame("java.net.InetAddress", "<clinit>", Frame.Kind.PLATFORM);
    var program = new Frame("shop.Mail", "send", Frame.Kind.PROGRAM);
    var seen = new Observation.Known(new Load("/usr/lib/jvm/lib/libnet.so", true), List.of(library, initializer, program), Set.of(Observation.Known.call(initializer, program)), null,
        null, List.of(), List.of(), false);
    assertEquals(Action.ALLOW, Judge.judge(seen).action());
  }
}

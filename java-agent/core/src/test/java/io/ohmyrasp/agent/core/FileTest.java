package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.dump;
import static io.ohmyrasp.agent.core.Seen.forward;
import static io.ohmyrasp.agent.core.Seen.include;
import static io.ohmyrasp.agent.core.Seen.list;
import static io.ohmyrasp.agent.core.Seen.read;
import static io.ohmyrasp.agent.core.Seen.serve;
import static io.ohmyrasp.agent.core.Seen.write;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.core.UseFile.Kept;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Who chose a file or a page, however the path to it is written. */
class FileTest {

  /** A stranger who may say the whole path can read every file that the program can read. */
  @Test
  void aStrangerMayNotNameAnyFileOfTheMachine() {
    for (String path : new String[] {"/srv/shop/report.txt", "C:\\shop\\data\\report.txt", "C:/shop/data/report.txt", "\\shop\\data\\report.txt"}) {
      for (String before : new String[] {"", "path=", "copy "}) {
        read(path).sends("body", before + path).byStranger().isBlocked(Choice.READ_ELSEWHERE);
      }
    }
    read("a").sends("query file", "a").byStranger().isAllowed();
  }

  /** The path to a private file has many spellings that all lead there. */
  @Test
  void aPrivateFileIsPrivateHoweverItIsNamed() {
    for (String path : new String[] {"/etc/passwd", "/etc//passwd", "/./etc/passwd", "//etc/passwd", "/srv/../etc/passwd", ".ssh/id_rsa", "WEB-INF/web.xml", "C:\\Windows\\win.ini"}) {
      read(path).sends("query file", path).isBlocked(Choice.READ_PRIVATE);
      write(path).sends("query file", path).isBlocked(Choice.WRITE_ELSEWHERE);
    }
    String url = "file:///C:/Windows/win.ini";
    include(url, null).sends("body", "<!DOCTYPE r [<!ENTITY x SYSTEM \"" + url + "\">]>").isBlocked(Choice.READ_PRIVATE);
    // A directory below the program's own may be called like one of the system.
    read("etc/report.txt").sends("query file", "etc/report.txt").isAllowed();
    // Whoever says the directory only has not said which file it is.
    read("/srv/shop/WEB-INF/web.xml").sends("query part", "WEB-INF/").writes("/srv/shop/", "web.xml").isAllowed();
  }

  /** Windows drops the dots and blanks at the end of a name, and what stands behind a colon belongs to the same file. */
  @Test
  void aPageIsAPageHoweverItsNameEnds() {
    for (String end : new String[] {".", " ", ". .", "/", "::$DATA", ":a.txt"}) {
      write("/srv/webapps/shop/upload/shell.jsp" + end).sends("filename", "shell.jsp" + end).isBlocked(Choice.WRITE_RUNNABLE);
    }
    write("/srv/webapps/shop/NEWS.JSP").sends("query template", "old.jsp").writes("/srv/webapps/shop/", "NEWS.JSP").isAllowed();
    write("/srv/webapps/shop/news.jsp").sends("form type", ".js").isAllowed();
  }

  /** The program may have worked out where the path leads. Then only what the client wrote in front of it tells that he went up. */
  @Test
  void aStepUpCountsWhereverItStands() {
    for (String sent : new String[] {"../conf/app.xml", "./../conf/app.xml", "a/../../conf/app.xml", "v1..v2 ../conf/app.xml"}) {
      read("/srv/shop/conf/app.xml").sends("query file", sent).writes("/srv/shop/").isBlocked(Choice.READ_ELSEWHERE);
    }
    read("/srv/shop/files/./../conf/app.xml").sends("query file", "./../conf/app.xml").writes("/srv/shop/files/").isBlocked(Choice.READ_ELSEWHERE);
    read("/srv/../../a").sends("query files", "one.txt,two.txt,../../a,three.txt").isBlocked(Choice.READ_ELSEWHERE);
    for (String file : List.of("a b/c.txt", "d (1), e.txt")) {
      read("/srv/" + file).sends("query files", "../a b/c.txt,../d (1), e.txt").writes("/srv/").isBlocked(Choice.READ_ELSEWHERE);
    }
    // Whoever names a file names its directory.
    list("../keys/").sends("query file", "../keys/a.txt").isBlocked(Choice.READ_ELSEWHERE);
  }

  /** It does not help to send what is behind the step up in another value as well. */
  @Test
  void nothingElseThatWasSentHidesAStepUp() {
    for (List<String> values : List.of(List.of("conf/app.xml", "../conf/app.xml"), List.of("../conf/app.xml", "conf/app.xml"))) {
      read("/srv/shop/conf/app.xml").sends("query a", values.get(0)).sends("query b", values.get(1)).writes("/srv/shop/").isBlocked(Choice.READ_ELSEWHERE);
      write("/srv/shop/conf/app.xml").sends("query a", values.get(0)).sends("query b", values.get(1)).writes("/srv/shop/").isBlocked(Choice.WRITE_ELSEWHERE);
    }
    read("/srv/shop/conf/app.xml").sends("path", "/files/../../conf/app.xml").sends("query a", "conf/app.xml").writes("/srv/shop/").isBlocked(Choice.READ_ELSEWHERE);
  }

  /** It keeps the same picture in several formats, or asks for a name with an ending that it allows, and uses the name without that. */
  @Test
  void aProgramMayTakeTheEndingOff() {
    for (String sent : List.of("../../conf/app.xml.png", "tea/../../../conf/app.xml.png", "..%2f..%2fconf%2fapp.xml.png", "../../conf/app.xml.")) {
      for (String path : List.of("/srv/conf/app.xml", "/srv/shop/files/../../conf/app.xml", "../../conf/app.xml")) {
        read(path).sends("query file", sent).writes("/srv/shop/files/").byStranger().isBlocked(Choice.READ_ELSEWHERE);
        write(path).sends("query file", sent).writes("/srv/shop/files/").byStranger().isBlocked(Choice.WRITE_ELSEWHERE);
      }
    }
    read("/srv/conf/app.xml").sends("body", "see ../../conf/app.xml.png, and /srv/tea").writes("/srv/").byStranger().isBlocked(Choice.READ_ELSEWHERE);
    read("/srv/conf/app").sends("query file", "../../conf.d/app").writes("/srv/").byStranger().isAllowed();
    // Another picture beside his has the same name, and he went nowhere.
    read("/srv/shop/images/logo.svg").sends("form page", "<img src='../images/logo.png'>").writes("/srv/shop/").byStranger().isAllowed();
    read("/srv/shop/images/logo").sends("query file", "tea/../images/logo.png").writes("/srv/shop/").byStranger().isAllowed();
    read("/srv/shop/old/app").sends("query file", "../old.d/app.png").writes("/srv/shop/").byStranger().isAllowed();
    read("/srv/shop/old").sends("query file", "../old.d/app").writes("/srv/shop/").byStranger().isAllowed();
  }

  /** The path may stand in a list, an address, a document or a call, and what is beside these signs does not belong to it. */
  @Test
  void aStepUpCountsBetweenAnyTwoSigns() {
    for (char sign : "\"'<>|,;&?=()# ".toCharArray()) {
      read("/srv/shop/conf/app.xml").sends("body", "a" + sign + "../conf/app.xml" + sign + "b").writes("/srv/shop/").isBlocked(Choice.READ_ELSEWHERE);
    }
  }

  /** The first request to another server makes Java read its settings. Somebody may be writing about directories just then. */
  @Test
  void whoeverMentionsADirectoryNamesNoFileInIt() {
    String text = "They moved from /etc to /usr, and \"/proc/self\" too";
    // All is as it was without the text: nobody can say why this is read, and programs often look at how they are doing.
    read("/etc/java-17-openjdk/net.properties").sends("form text", text).byStranger().isRecorded(Choice.READ_PRIVATE);
    read("/proc/self/auxv").sends("form text", text).byStranger().isAllowed();
    for (String path : List.of("/etc/java-17-openjdk/net.properties", "/proc/self/auxv")) read(path).sends("query files", "a.txt, " + path).byStranger().isBlocked(Choice.READ_PRIVATE);
    write("../../shop.log").sends("form text", "for (; at >= 0; at = text.indexOf(\"..\", at + 1)) {").byStranger().isRecorded(Choice.WRITE_ELSEWHERE);
    for (String file : List.of("../b.txt", "../b", "/etc/shadow", "..")) {
      String path = file.startsWith("/") ? file : "/srv/files/" + file;
      read(path).sends("query files", "a.txt," + file).writes("/srv/files/").byStranger().isBlocked(file.startsWith("/") ? Choice.READ_PRIVATE : Choice.READ_ELSEWHERE);
    }
    read("/etc/shop.conf").sends("query files", "a,/etc/shop").writes(".conf").byStranger().isBlocked(Choice.READ_PRIVATE);
    read("/srv/shop/WEB-INF/web.xml").sends("form text", "What is /other/WEB-INF/web.xml for?").byStranger().isAllowed();
  }

  /** Somebody starts a job with a remark, and a minute later Git reads its settings for somebody else. */
  @Test
  void whoeverMentionsAWayUpNamesNoFileThere() {
    String path = "/etc/gitconfig";
    for (String text : List.of("O'Brien & Sons; a < b ${HOME} ../etc", "see ../etc", "cd ../../etc/ && ls", "a ../etc b", "see ../etc/hosts for it", "it was in \"../old files/../etc\" then")) {
      read(path).byStranger().isNotBlamedOn(text);
      write(path).byUser().isNotBlamedOn(text);
    }
    // The program puts the name of its file behind the directory of a customer.
    for (String sent : List.of("../etc", "../../etc/", "..//etc", "./../etc", "..%2fetc", "{\"customer\": \"../etc\"}", "<customer>../etc</customer>", "../old files/../etc")) {
      assertEquals(Action.BLOCK, read(path).sends("query customer", sent).writes("/srv/customers/", "/gitconfig").judged().action(), sent);
    }
    read(path).sends("form text", "see ../../etc/gitconfig for it").isBlocked(Choice.READ_PRIVATE);
  }

  /** Kubernetes calls a directory {@code ..data}. */
  @Test
  void twoDotsInANameGoNowhere() {
    for (String path : new String[] {"/srv/conf/..data/app.xml", "/srv/conf/data../app.xml"}) read(path).sends("query range", "..").isAllowed();
  }

  /** It goes up more often than it has to, so that it surely begins at the root, and looks how its machine is doing. */
  @Test
  void aProgramMayFindItsOwnWayToTheRoot() {
    read("/srv/shop/../../../../proc/self/cgroup").sends("query id", "7").writes("/../").isAllowed();
    read("/srv/shop/../../../../etc/shadow").sends("query id", "7").writes("/../").isRecorded(Choice.READ_PRIVATE);
  }

  /** A server sends the text of a page to its clients and runs what stands between these signs. */
  @Test
  void aStrangerMayNotAddCodeToAPage() {
    // Somebody may put it on a server later.
    for (Kept kept : List.of(Kept.TO_RUN, Kept.NOT_KNOWN)) {
      for (String code : new String[] {"<%= 1 %>", "<jsp:include page=\"/a.txt\"/>", "${param.a}", "#{param.a}"}) {
        write("/srv/shop/news.jsp", kept, "<h1>" + code + "</h1>").sends("form text", code).writes("/srv/shop/news.jsp", "<h1>", "</h1>").isBlocked(Choice.WRITE_CODE);
      }
      write("/srv/shop/news.jsp", kept, "<h1>Kim (new)</h1>").sends("form text", "Kim (new)").writes("/srv/shop/news.jsp", "<h1>", "</h1>").isAllowed();
    }
    String page = "<h1><%= 1 %></h1>";
    write("/srv/shop/news.jsp", page).sends("form text", page).writes("/srv/shop/news.jsp").isBlocked(Choice.RUN_SCRIPT);
    write("/srv/files/news.jsp", Kept.NOT_KNOWN, page).sends("form text", page).writes("/srv/files/news.jsp").isAllowed();
    // Where no server is known to run it, it may be a text that people work on.
    for (Kept kept : List.of(Kept.TO_RUN, Kept.NOT_KNOWN)) {
      Seen typed = write("/srv/files/news.jsp", kept, "<!-- shop -->\n" + page + "\n").sends("form text", page).writes("/srv/files/news.jsp", "<!-- shop -->\n").byUser();
      if (kept == Kept.TO_RUN) typed.isBlocked(Choice.WRITE_CODE);
      else typed.isRecorded(Choice.WRITE_CODE);
    }
  }

  /** Every archive has a directory with that name, and an application that a server runs keeps it from its clients. */
  @Test
  void whatAnArchiveSaysOfItselfIsPrivateOnlyWhereAServerRunsIt() {
    String path = "/srv/git/shop/META-INF/MANIFEST.MF";
    write(path, Kept.NOT_KNOWN, null).sends("form file", path).byUser().isAllowed();
    write(path, Kept.TO_RUN, null).sends("form file", path).byUser().isBlocked(Choice.WRITE_ELSEWHERE);
  }

  /** Whoever brings an application brings everything in it. */
  @Test
  void anApplicationHasADirectoryOfItsOwn() {
    assertEquals("/srv/webapps/shop", UseFile.unpacked("/srv/webapps/shop.war"));
    assertEquals("/srv/webapps/shop/", UseFile.unpacked("/srv/webapps/shop/WEB-INF"));
    assertNull(UseFile.unpacked("/srv/webapps/shop/news.jsp"));
  }

  /** Programs write scripts for tools that draw charts. Text is a value there, also between backquotes. */
  @Test
  void aStrangerMayWriteTheTitleOfAChartButNoCode() {
    write("/tmp/chart.js", "chart.title = `Sales (2024)`").sends("query title", "Sales (2024)").writes("chart.title = `", "`").isAllowed();
    write("/tmp/chart.gp", "set title \"Sales 2024\"").sends("query title", "Sales 2024").writes("set title \"", "\"").isAllowed();
    write("/tmp/chart.gp", "set title \"\"; system \"id\"").sends("query title", "\"; system \"id").writes("set title \"", "\"").isBlocked(Choice.WRITE_CODE);
    for (String path : new String[] {"/tmp/chart.js", "/tmp/chart.gp", "/srv/shop/a.php"}) assertTrue(UseFile.isScript(path), path);
    assertFalse(UseFile.isScript("/tmp/chart.png"));
  }

  /** People who write scripts type them, and the program puts lines of its own around that. A stranger may not add any. */
  @Test
  void whoeverWasLetInMayTypeLinesOfAScript() {
    for (String typed : new String[] {"tar czf a.tgz $HOME", "cd /srv\nls | wc"}) {
      Seen job = write("/srv/jobs/a.sh", "#!/bin/sh\n" + typed + "\nexit 0\n").sends("form script", typed).writes("#!/bin/sh", "exit 0");
      job.isBlocked(Choice.WRITE_CODE);
      job.byUser().isRecorded(Choice.WRITE_CODE);
    }
    write("/srv/jobs/a.sh", "echo hi\nls | wc\n").sends("form text", "hi\nls | wc").writes("echo ").byUser().isBlocked(Choice.WRITE_CODE);
  }

  /** Many forms send one to say where to go on. */
  @Test
  void aSlashAloneNamesNoFile() {
    read("/").sends("query next", "/").byStranger().isAllowed();
  }

  /** On Windows a directory may be called like one that belongs to the machine elsewhere. */
  @Test
  void aDiskOfWindowsHasPlacesOfItsOwn() {
    for (String path : new String[] {"D:\\dev\\projects\\reports\\may.csv", "d:/etc/shop/list.txt", "E:/root/plan.txt", "D:\\boot\\shoes.csv"}) {
      read(path).sends("form file", path).byUser().isAllowed();
      list(path).sends("form file", path).isRecorded(Choice.READ_ELSEWHERE);
      write(path).sends("form file", path).byUser().isAllowed();
    }
    for (String path : new String[] {"C:\\Windows\\win.ini", "c:/windows/system32/config/sam", "C:/Users/Administrator/a.txt", "file:/C:/WinNT/a.txt", "\\windows\\win.ini", "D:\\Users\\kim\\.ssh\\id_rsa"}) {
      read(path).sends("form file", path).byUser().isBlocked(Choice.READ_PRIVATE);
    }
  }

  /** Gnuplot runs a command wherever a value may stand. OpenTSDB, CVE-2020-35476. */
  @Test
  void whoeverAsksForAChartStartsNoProgramInIt() {
    for (String value : new String[] {"[0:system('id')]", "[0:shell('id')]", "[0:`id`]", "[0:1];system 'id'"}) {
      write("/tmp/chart.gp", "set title 'Sales'\nset yrange " + value + "\nplot 'sales.dat'").sends("query yrange", value).byStranger().isBlocked(Choice.WRITE_CODE);
    }
    write("/tmp/chart.gp", "set title 'Our system (new)'\nset yrange [0:100]\nset key top").sends("query yrange", "[0:100]").byStranger().isAllowed();
    // The same words stand in many texts and scripts.
    write("/srv/notes/a.txt", "The key feature of the system (see below) is speed.").isAllowed();
    write("/srv/jobs/clean.sh", "awk '{ key = $1; system(\"rm \" key) }' old.txt\n").isAllowed();
  }

  /** A page that is asked for may have to be made first. Then the request names it, and somebody who uploads one does so too. */
  @Test
  void whoeverAsksForAPageHasChosenOnlyThatOne() {
    String page = "/srv/webapps/shop/news.jsp";
    write(page).sends("path", "/news.jsp").writes(page).isAllowed();
    write(page).sends("path", "/about.jsp").writes("news.jsp").isAllowed();
    write(page).sends("path", "/about.jsp/").byUser().isAllowed();
    write(page).sends("path", "/types/.jsp/edit").isAllowed();
    // The directory that the page is in has a page of its own.
    write("/srv/webapps/shop/pages.jsp").sends("path", "/shop/pages/7.jsp").isAllowed();
    for (String path : new String[] {"/upload/shell.jsp", "/upload/Shell.JSP"}) {
      write("/srv/webapps/shop/1_Shell.jsp").sends("path", path).isBlocked(Choice.WRITE_RUNNABLE);
    }
    write("/srv/webapps/shop/shell.jsp").sends("header referer", "shell.jsp/").isBlocked(Choice.WRITE_RUNNABLE);
  }

  /** Every server has its own way to read an address, and a login that reads it another way opens the wrong page. */
  @Test
  void nobodyMayWriteAnAddressInAWayThatServersReadDifferently() {
    for (String path : new String[] {
        // letters and dots that nobody has to encode, in ways that only some servers know
        "/%U0061dmin", "/setup/%U002e%U002e/log.jsp", "/a%c0%80/admin", "/a%u0000/admin",
        // Jetty took any sign for a digit
        "/x%5<%2>%2>/admin", "/x%252%3F%2>%2>/admin", "/.%3;/admin",
        // encoded four times over
        "/a%25252520b"}) {
      serve(path).isBlocked(Choice.MISLEAD_CHECK);
    }
    for (String path : new String[] {"/a%252520b", "/a%80b", "/sale/50%up", "/sale/50%up/a"}) serve(path).isAllowed();
  }

  /** The program adds what the client sent to an address of its own. */
  @Test
  void aPieceOfAnAddressMisleadsLikeAWholeOne() {
    forward("/pages/%2e%2e/admin.jsp").sends("query page", "%2e%2e/admin.jsp").writes("/pages/").isBlocked(Choice.MISLEAD_CHECK);
    forward("/pages/%61dmin.jsp").sends("query page", "%61dmin.jsp").writes("/pages/").isBlocked(Choice.MISLEAD_CHECK);
    forward("/app/rest/users;.jsp").sends("query suffix", ";.jsp").writes("/app/rest/users").isBlocked(Choice.MISLEAD_CHECK);
    // Whoever says the directory only has not said which page it is.
    forward("/WEB-INF/home.jsp").sends("query part", "/WEB-INF/").writes("home.jsp").isAllowed();
  }

  @Test
  void aPathHasOneStraightForm() {
    for (String[] pair : new String[][] {{"/a//b", "/a/b"}, {"./a", "a"}, {"/a/", "/a"}, {"/a/./b/../c", "/a/c"}, {"../a", "../a"}, {"/A\\b", "/a/b"}, {"/a/b.c", "/a/b.c"}, {"/a/.b", "/a/.b"}}) assertEquals(pair[1], Places.straight(pair[0]));
  }

  @Test
  void aLongAddressTakesNoTime() {
    IndexTest.assertQuick("a million steps", () -> serve("/a".repeat(1_000_000)).isAllowed());
    serve("/a".repeat(1000) + ";x=1/..;/b").isBlocked(Choice.MISLEAD_CHECK);
    serve("/a;x=1/b;y=2/..;z=3").isBlocked(Choice.MISLEAD_CHECK);
  }

  /** java.io.File and java.nio.file.Path make one slash out of two before anybody opens the file, and most programs take out "/./" and "/x/..". */
  @Test
  void anotherSlashHidesNobody() {
    for (String sent : new String[] {"/etc//passwd", "/etc/./passwd", "/etc/x/../passwd", "../../etc//passwd", "file:///etc//passwd"}) {
      read("/etc/passwd").sends("query file", sent).isBlocked(Choice.READ_PRIVATE);
    }
  }

  @Test
  void anotherSlashHidesNobodyWhoWasLetIn() {
    for (String sent : new String[] {"/etc//shadow", "/etc/./shadow"}) read("/etc/shadow").sends("query file", sent).byUser().isBlocked(Choice.READ_PRIVATE);
  }

  @Test
  void anotherSlashOpensNoHiddenDirectory() {
    for (String sent : new String[] {"WEB-INF//web.xml", "WEB-INF/./web.xml"}) read("/srv/shop/WEB-INF/web.xml").sends("query file", sent).writes("/srv/shop/").isBlocked(Choice.READ_PRIVATE);
  }

  /** The lower case of the letter that a Turkish keyboard has beside the i is two characters long, and the judgement ends in an exception. The agent then lets the file be written. */
  @Test
  void aLetterThatGrowsLetsNoPageThrough() {
    write("/srv/webapps/shop/upload/\u0130.jsp").sends("filename", "\u0130.jsp").isBlocked(Choice.WRITE_RUNNABLE);
  }

  /** The program gives the upload a new name and keeps the suffix. Windows drops the dot at the end. */
  @Test
  void aDotBehindTheSuffixLetsNoPageThrough() {
    for (String suffix : new String[] {"jsp.", "JSP.", "jspx."}) {
      write("/srv/webapps/shop/upload/7." + suffix).sends("form type", suffix).writes("/srv/webapps/shop/upload/", "7.").isBlocked(Choice.WRITE_RUNNABLE);
    }
  }

  /** Whole paths of files that are nobody's secret. A stranger may not name them, and in these forms he may. */
  @Test
  void aWholePathIsOneHoweverItBegins() {
    String path = "/srv/shop/report.txt";
    for (String sent : new String[] {"/" + path, "file:" + path, "file://" + path, "path:" + path}) read(path).sends("query file", sent).byStranger().isBlocked(Choice.READ_ELSEWHERE);
  }

  @Test
  void aDirectoryMayHaveABlankInItsName() {
    for (String path : new String[] {"C:\\Program Files\\Shop\\users.txt", "/my shop/report.txt"}) read(path).sends("query file", path).byStranger().isBlocked(Choice.READ_ELSEWHERE);
  }

  /** A program may keep files for its clients and let them name the place. Code is not among them. */
  @Test
  void aPlaceForClientsIsNoneForCode() {
    write("/srv/up/tool.txt", UseFile.Kept.FOR_CLIENTS).sends("query file", "/srv/up/tool.txt").byStranger().isAllowed();
    write("/srv/up/tool.jar", UseFile.Kept.FOR_CLIENTS).sends("query file", "/srv/up/tool.jar").byStranger().isBlocked(Choice.WRITE_ELSEWHERE);
  }

  /** The machine runs what lies there. A script that is only written names no program that the client could start by a word. */
  @Test
  void whoeverNamesAFileOfTheMachineHasItRun() {
    write("/etc/cron.d/run.sh").sends("filename", "run.sh").writes("/etc/cron.d/").isBlocked(Choice.WRITE_RUNNABLE);
    write("/srv/jobs/a.sh", "git fetch\ndate").sends("query tool", "git").writes(" fetch\ndate").isAllowed();
    write("/srv/jobs/a.sh", "cd /srv\nreboot").sends("query name", "reboot").writes("cd /srv\n").isBlocked(Choice.WRITE_CODE);
  }

  /** A page for the people who run the program hands out its memory, and nobody asked for a login. The program chose the file. */
  @Test
  void theMemoryOfAProgramIsForThePeopleWhoRunIt() {
    String file = "/tmp/heapdump7431.hprof";
    dump(file).serving().byStranger().isBlocked(Choice.READ_MEMORY);
    dump(file).serving().isBlocked(Choice.READ_MEMORY);
    assertEquals(Author.OUTSIDE, dump(file).serving().judged().author());
    dump(file).serving().byUser().isAllowed();
    // They may do that from their own network, with a login that we cannot read or none.
    dump(file).serving().byStranger().fromNearby().isRecorded(Choice.READ_MEMORY);
    dump(file).serving().byStranger().seemsFromHere().isRecorded(Choice.READ_MEMORY);
    dump(file).serving().byPeer().isRecorded(Choice.READ_MEMORY);
    // A timer, or somebody at the machine.
    dump(file).isAllowed();
    // It is a file, too.
    dump("/srv/shop/a.hprof").sends("query to", "/srv/shop/a.hprof").byStranger().fromNearby().isBlocked(Choice.WRITE_ELSEWHERE);
  }

  /** The program works out where the path leads. A sign in the name of a directory that he goes into and out of again hides the way up. */
  @Test
  void aSignInANameHidesNoStepUp() {
    for (String sent : new String[] {"../a&b/../conf/app.xml", "../a b/../conf/app.xml", "../a,b/../conf/app.xml"}) {
      read("/srv/shop/conf/app.xml").sends("query file", sent).writes("/srv/shop/").isBlocked(Choice.READ_ELSEWHERE);
    }
  }

  /** People write such links into every page. They do not name each file that begins with the same word. */
  @Test
  void aStepUpNamesAWholeName() {
    for (String text : List.of("../shop", "look at C:\\x and ../shop for this", "<a href=\"../shop\">there</a>")) {
      for (String file : List.of("/opt/osgi/modules/shop-hours_1.0 (new).jar", "/srv/data/my-shop", "/srv/data/shop (2).txt")) {
        write(file, UseFile.Kept.NOT_KNOWN).isNotBlamedOn(text);
        read(file).isNotBlamedOn(text);
      }
    }
    for (String file : List.of("/srv/shop", "/srv/shop.jsp", "/srv/shop/a.txt")) read(file).sends("query page", "../shop").byStranger().isBlocked(Choice.READ_ELSEWHERE);
    // With a directory it is more than a word, and the program may add to the name.
    read("/etc/cron.d/x-small.png").sends("query page", "../../etc/cron.d/x").byStranger().isBlocked(Choice.READ_PRIVATE);
    read("/srv/keys/x-small.png").sends("query page", "../keys/x").byStranger().isBlocked(Choice.READ_ELSEWHERE);
  }
}

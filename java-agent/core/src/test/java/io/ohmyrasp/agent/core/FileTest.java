package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.forward;
import static io.ohmyrasp.agent.core.Seen.include;
import static io.ohmyrasp.agent.core.Seen.read;
import static io.ohmyrasp.agent.core.Seen.serve;
import static io.ohmyrasp.agent.core.Seen.write;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
  }

  /** The program may have worked out where the path leads. Then only what the client wrote in front of it tells that he went up. */
  @Test
  void aStepUpCountsWhereverItStands() {
    for (String sent : new String[] {"../conf/app.xml", "./../conf/app.xml", "a/../../conf/app.xml", "v1..v2 ../conf/app.xml"}) {
      read("/srv/shop/conf/app.xml").sends("query file", sent).writes("/srv/shop/").isBlocked(Choice.READ_ELSEWHERE);
    }
    read("/srv/shop/files/./../conf/app.xml").sends("query file", "./../conf/app.xml").writes("/srv/shop/files/").isBlocked(Choice.READ_ELSEWHERE);
  }

  /** The path may stand in a list, an address, a document or a call, and what is beside these signs does not belong to it. */
  @Test
  void aStepUpCountsBetweenAnyTwoSigns() {
    for (char sign : "\"'<>|,;&?=()# ".toCharArray()) {
      read("/srv/shop/conf/app.xml").sends("body", "a" + sign + "../conf/app.xml" + sign + "b").writes("/srv/shop/").isBlocked(Choice.READ_ELSEWHERE);
    }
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
    for (String code : new String[] {"<%= 1 %>", "<jsp:include page=\"/a.txt\"/>", "${param.a}", "#{param.a}"}) {
      write("/srv/webapps/shop/news.jsp", "<h1>" + code + "</h1>").sends("form text", code).writes("/srv/webapps/shop/news.jsp", "<h1>", "</h1>").isBlocked(Choice.WRITE_CODE);
    }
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

  /** Gnuplot runs a command wherever a value may stand. OpenTSDB, CVE-2020-35476. No program draws a chart like that. */
  @Test
  void aChartThatStartsAProgramIsAnAttackWhoeverWroteIt() {
    for (String line : new String[] {"set yrange [0:system('id')]", "set y2range [0:shell('id')]", "set key top;system id", "set grid; system 'id'"}) write("/tmp/chart.gp", "set title 'Sales'\n" + line).isBlocked(Choice.KNOWN_ATTACK);
    write("/tmp/chart.gp", "set title 'Our system (new)'\nset yrange [0:100]\nset key top").isAllowed();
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
    for (String path : new String[] {"/a%252520b", "/sale/50%up", "/sale/50%up/a"}) serve(path).isAllowed();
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
}

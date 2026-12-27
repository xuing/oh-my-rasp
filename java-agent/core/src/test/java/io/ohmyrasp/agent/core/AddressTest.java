package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.connect;
import static io.ohmyrasp.agent.core.Seen.include;
import static io.ohmyrasp.agent.core.Seen.load;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

/** Somebody sends a URL, and the program opens it. Where it leads is not always what it looks like. */
class AddressTest {

  /** The program opens {@code url}, all of which the client sent. */
  private static Seen opens(String url) {
    return connect(url).sends("query url", url);
  }

  @Test
  void anAddressOfThisMachineIsOneHoweverItIsWritten() {
    for (String host : List.of("localhost", "LocalHost", "localhost.", "shop.localhost", "127.0.0.1", "127.1", "0", "0.0.0.0", "0x7f000001", "2130706433", "0177.0.0.1", "[::1]", "[::]",
        "[0:0:0:0:0:0::1]", "[::127.0.0.1]", "[::7f00:1]", "[::ffff:127.0.0.1]", "[::0.0.0.0]", "[64:ff9b::7f00:1]", "[fe80::1%eth0]")) {
      opens("http://" + host + ":9200/_cat").isBlocked(Choice.CONNECT_INSIDE);
    }
  }

  @Test
  void aPlaceOutsideIsNoneOfThisMachine() {
    for (String host : List.of("example.com", "localhost.example.com", "128.0.0.1", "8.8.8.8", "[2001:db8::1]", "[2001:db8:1:2:3:4:5:6]")) opens("http://" + host + "/").isAllowed();
  }

  /** What a URL says behind the host, or before it, changes nothing about where it leads. */
  @Test
  void theHostEndsWhereItsNameDoes() {
    for (String url : List.of("http://localhost", "http://localhost/", "http://localhost:80", "http://localhost?page=1", "http://localhost#top", "http://localhost\\page", "http://kim@localhost/",
        "http://localhost/@example.com/", "http://localhost?@example.com", "http://localhost#@example.com", "http://localhost\\@example.com", "http://example.com@localhost/")) {
      opens(url).isBlocked(Choice.CONNECT_INSIDE);
    }
    for (String url : List.of("http://example.com/@localhost/", "http://example.com?next=http://localhost/", "http://localhost@example.com/")) opens(url).isAllowed();
  }

  /** Hosters answer there with the keys of the machine, also when a person asks who may set the program up. */
  @Test
  void nobodyAsksForWhatTheHosterKeeps() {
    for (String host : List.of("169.254.169.254", "100.100.100.200", "metadata.google.internal", "[fd00:ec2::254]")) {
      connect("http://" + host + "/latest").sends("query host", host).byUser().isBlocked(Choice.CONNECT_INSIDE);
    }
  }

  /** The name of another machine may begin like that of this one. */
  @Test
  void aLongerNameIsAnotherOne() {
    connect("http://localhost:9200/a").sends("form text", "localhost.example.com").byStranger().isAllowed();
    connect("http://localhost:9200/a").sends("form text", "localhost.").byStranger().isBlocked(Choice.CONNECT_INSIDE);
  }

  /** What nobody told its address gives itself one of these. Hosters answer only at a few of them. */
  @Test
  void aPrinterMayHaveGivenItselfItsAddress() {
    connect("http://169.254.42.17/status").sends("form printer", "169.254.42.17").fromNearby().isAllowed();
    connect("http://169.254.42.17/status").sends("form printer", "169.254.42.17").byUser().isRecorded(Choice.CONNECT_PRIVATE);
    connect("http://169.254.42.17/status").sends("form printer", "169.254.42.17").byStranger().isBlocked(Choice.CONNECT_PRIVATE);
    for (String hoster : new String[] {"169.254.169.254", "169.254.170.2", "169.254.0.23", "169.254.42.42", "100.100.100.200", "168.63.129.16", "192.0.0.192", "0xa9fea9fe", "[::ffff:169.254.42.42]"}) {
      connect("http://" + hoster + "/latest").sends("form printer", hoster).byUser().isBlocked(Choice.CONNECT_INSIDE);
    }
  }

  /** A document in several files stays one, however the program writes where they are. */
  @Test
  void aPartOfADocumentLiesBesideIt() {
    for (String base : new String[] {"file:///srv/books/book.xml", "file:/srv/books/book.xml"}) {
      for (String part : new String[] {"file:///srv/books/chapter.xml", "file:/srv/books/parts/chapter.xml"}) {
        include(part, base).sends("body", "<book><include href='" + part + "'/><include href='chapter.xml'/></book>").byStranger().isAllowed();
      }
      for (String other : new String[] {"file:///srv/keys/a.xml", "file:/srv/books/../keys/a.xml", "file:////srv/books/a.xml"}) {
        include(other, base).sends("body", "<include href='" + other + "'/>").byStranger().isBlocked(Choice.READ_ELSEWHERE);
      }
    }
  }

  /** With four slashes it is another machine for Windows, and with two it is one for Java. */
  @Test
  void aPartOfADocumentOnAnotherMachineIsNotBesideIt() {
    include("file:////stock/books/a.xml", "file://stock/books/book.xml").sends("body", "<include href='file:////stock/books/a.xml'/>").byStranger().isBlocked(Choice.READ_ELSEWHERE);
  }

  @Test
  void aPageMayBeAskedForInEveryUsualWay() {
    for (String scheme : List.of("http", "HTTPS", "ws", "wss")) opens(scheme + "://example.com/news").isAllowed();
    for (String scheme : List.of("gopher", "dict", "ftp")) opens(scheme + "://example.com/news").isBlocked(Choice.CONNECT_INSIDE);
    // Who was let in may look after the files of the machine.
    for (String scheme : List.of("file", "FILE")) opens(scheme + ":///srv/data/report.txt").byUser().isAllowed();
  }

  /** Whoever gives a name, a password or a path asks for something there. Whoever names the server alone leaves that to the program. */
  @Test
  void namingAServerIsLessThanAskingIt() {
    connect("http://localhost:9200/").sends("query host", "localhost:9200/").isRecorded(Choice.CONNECT_INSIDE);
    connect("http://localhost:9200/a").sends("query host", "localhost:9200/a").isBlocked(Choice.CONNECT_INSIDE);
    connect("http://localhost/a").sends("query host", "localhost/a").isBlocked(Choice.CONNECT_INSIDE);
    connect("http://kim:secret@localhost:9200").sends("query url", "http://kim:secret@localhost:9200").isBlocked(Choice.CONNECT_INSIDE);
    connect("http://localhost:9200/_cat").readsWhatItSent().isBlocked(Choice.CONNECT_INSIDE);
  }

  /** A program calls itself where the request was sent to, and that says more than a word that stands somewhere in a document. */
  @Test
  void whoeverUsesTheNameInADocumentDidNotSendTheProgramThere() {
    connect("tcp://localhost:38629").sends("body", "{\"server\": localhost, \"tries\": 3}").sends("header host", "localhost:42931").byStranger().isAllowed();
  }

  /** The program asks the server that it was told, and hands the whole address on to it. */
  @Test
  void anAddressInNumbersIsNoName() {
    // Many people know the name of a server that only the company reaches. Nobody outside knows its number.
    connect("http://intranet.example/status", "10.1.2.3").sends("form host", "intranet.example").byStranger().isRecorded(Choice.CONNECT_PRIVATE);
    for (String host : List.of("10.1.2.3", "[fd00::7]")) connect("http://" + host + "/status").sends("form host", host).byStranger().isBlocked(Choice.CONNECT_PRIVATE);
  }

  /** One number may stand for the whole address, in ten digits or in sixteen. A name that looks like it would be there by chance. */
  @Test
  void anAddressInOneNumberIsAnAddress() {
    String[][] addresses = {{"169552957", "10.27.44.61"}, {"0x0a1b2c3d", "10.27.44.61"}, {"0X0A1B2C3D", "10.27.44.61"}, {"0x0a4e5f67", "10.78.95.103"}, {"0X0A4E5F67", "10.78.95.103"},
        {"0x0a000089", "10.0.0.137"}};
    for (String[] address : addresses) connect("http://" + address[0] + "/status", address[1]).sends("query host", address[0]).byStranger().isBlocked(Choice.CONNECT_PRIVATE);
    connect("http://deadbeef/status", "10.27.44.61").sends("query host", "deadbeef").isAllowed();
  }

  @Test
  void theSamePlaceMayStandInAUrlTwice() {
    connect("http://localhost:9200/?from=http://localhost:9200/_cat").sends("query url", "http://localhost:9200/_cat").writes("/?from=").isBlocked(Choice.CONNECT_INSIDE);
  }

  /** Whoever says from where chooses the code, unless he only says that it is this machine. */
  @Test
  void codeComesFromTheServerThatSomebodyNames() {
    load("http://files.example.com/plugins/a.jar").sends("query host", "files.example.com").isBlocked(Choice.LOAD_CODE);
    load("http://localhost:8080/plugins/a.jar").sends("query host", "localhost:8080").isAllowed();
  }

  /** It reached the program at the same port, so it could as well have gone there itself. */
  @Test
  void aClientNearbyMayAskForThePortThatItKnows() {
    record Asked(String url, int port) {}
    for (Asked asked : List.of(new Asked("http://localhost/a", 80), new Asked("HTTP://localhost/a", 80), new Asked("https://localhost/a", 443), new Asked("HTTPS://localhost/a", 443),
        new Asked("http://localhost:18080/a", 18080))) {
      opens(asked.url).byStranger().fromNearby().at(asked.port).isRecorded(Choice.CONNECT_INSIDE);
      opens(asked.url).byStranger().fromNearby().at(asked.port + 1).isBlocked(Choice.CONNECT_INSIDE);
    }
  }

  /** Programs open whatever they are told. Only then does it turn out that it leads nowhere. */
  @Test
  void whatLeadsNowhereDoesNoHarm() {
    for (String url : List.of("", "http:", "http://", "http:///news", "http://[", "http://[]", "http://[::host]/", "http://127.0.0.256/", "http://0x/", "http://:80/", "://", "c:/data/report.txt", "news")) {
      opens(url).isAllowed();
    }
  }

  /** Five letters say all there is to say about a host. */
  @Test
  void aShortNameInADocumentIsOneToo() {
    connect("http://127.1/").sends("body", "{\"host\": \"127.1\", \"note\": \"from here\"}").byStranger().isBlocked(Choice.CONNECT_INSIDE);
  }

  /** The agent remembers where a program goes by itself. Everybody can reach the rest, so that is nothing to remember. */
  @Test
  void aPlaceIsTheSameHoweverSomebodyAsksThere() {
    var place = new Connect("tcp://127.0.0.1:8080", null, false);
    for (String url : List.of("http://127.1:8080/a", "tcp://127.0.0.1:8080", "http://kim@[::ffff:127.0.0.1]:8080/b?c")) assertEquals(place, new Connect(url, "127.0.0.1", true).place());
    assertEquals(new Connect("file:/srv/a", null, false), new Connect("file:/srv/a", null, false).place());
    for (String url : List.of("file:/srv/a", "http://localhost/", "http://10.0.0.5/")) assertTrue(new Connect(url, null, false).isGuarded(), url);
    assertTrue(new Connect("http://intranet.example/", "10.0.0.5", false).isGuarded());
    assertFalse(new Connect("http://example.com/", null, false).isGuarded());
  }

  /** Code comes from another machine by a share of Windows as well as by a URL. */
  @Test
  void aPlaceOnAnotherMachineIsOneHoweverItIsWritten() {
    for (String place : List.of("http://example.com/a.jar", "jar:http://example.com/a.jar!/", "\\\\example.com\\share\\a.jar", "file://example.com/share/a.jar", "FILE://example.com/share/a.jar")) {
      load(place).sends("query plugin", place).isBlocked(Choice.LOAD_CODE);
    }
    for (String place : List.of("/srv/app/lib/a.jar", "file:/srv/app/lib/a.jar", "file:///srv/app/lib/a.jar", "file://localhost/srv/app/lib/a.jar", "FILE://localhost/srv/app/lib/a.jar",
        "jar:file://localhost/srv/app/lib/a.jar!/")) {
      load(place).sends("query plugin", place).isAllowed();
    }
  }

  /** A document that came without a directory has no neighbours. */
  @Test
  void aDocumentWithoutAPlaceMayNotReachForAnything() {
    include("/srv/keys/shop.xml", "order.xml").sends("body", "<!ENTITY x SYSTEM '/srv/keys/shop.xml'>").isBlocked(Choice.READ_ELSEWHERE);
  }

  /** Java leaves out the two slashes in front of a host that is not there, and keeps those further in. */
  @Test
  void aFileIsFoundAsJavaWritesIt() {
    assertTrue(new Written("file:///srv/report.txt").all().knows("file:/srv/report.txt"));
    connect("file:/data/maps//report.txt").sends("query url", "file:///data/maps//report.txt").byStranger().isBlocked(Choice.READ_ELSEWHERE);
  }

  /** Java opens a socket to 127.0.0.1 when a program asks it for the host 2130706433, and that is all that can be seen there. */
  @Test
  void aNumberThatIsAHostIsReadAlsoWhenItIsAlone() {
    for (String sent : new String[] {"2130706433", "127.1", "0x7f.1", "127.1:9200", "2130706433:9200", "//127.1:9200/_cat"}) {
      connect("tcp://127.0.0.1:9200", "127.0.0.1").sends("query host", sent).byStranger().isBlocked(Choice.CONNECT_INSIDE);
    }
    for (String sent : new String[] {"::1", "[::1]", "[::1]:9200"}) connect("tcp://[0:0:0:0:0:0:0:1]:9200", "0:0:0:0:0:0:0:1").sends("query host", sent).byStranger().isBlocked(Choice.CONNECT_INSIDE);
    for (String sent : new String[] {"10.0.5", "167772165", "10.0.5:9200"}) connect("tcp://10.0.0.5:9200", "10.0.0.5").sends("query host", sent).byStranger().isBlocked(Choice.CONNECT_PRIVATE);
  }

  @Test
  void anotherHostMayBeginLikeThisOne() {
    for (String other : new String[] {"http://10.0.0.51/x", "10.0.0.51", "10.0.0.5.example", "10.0.0.5x"}) connect("tcp://10.0.0.5:80", "10.0.0.5").sends("query host", other).byStranger().isAllowed();
    connect("tcp://db.corp.example:80", "10.0.0.5").sends("query host", "http://db.corp.example.com/").byStranger().isAllowed();
    for (String same : new String[] {"http://10.0.0.5/x", "10.0.0.5.", "10.0.0.5. Hurry", "10.0.0.5_8080", "10.0.0.5-10.0.0.9", "10.0.0.51, 10.0.0.5", "http://10.0.0.51/?to=10.0.0.5:80"}) {
      connect("tcp://10.0.0.5:80", "10.0.0.5").sends("query host", same).byStranger().isBlocked(Choice.CONNECT_PRIVATE);
    }
  }

  /** A port is a number, and a client that keeps it as one opens port 9200. */
  @Test
  void aZeroBeforeThePortChangesNothing() {
    connect("tcp://localhost:9200", "127.0.0.1").sends("query url", "http://localhost:09200/_cat").isBlocked(Choice.CONNECT_INSIDE);
    connect("tcp://127.0.0.1:9200", "127.0.0.1").sends("query url", "http://127.0.0.1:09200/_cat").isBlocked(Choice.CONNECT_INSIDE);
    connect("tcp://10.0.0.5:9200", "10.0.0.5").sends("query url", "http://10.0.0.5:09200/_cat").isBlocked(Choice.CONNECT_PRIVATE);
  }

  @Test
  void theSchemeOfAFileIsReadInAnyCase() {
    connect("FILE:///etc/passwd").sends("query url", "FILE:///etc/passwd").isBlocked(Choice.READ_PRIVATE);
  }

  /** The first is how the console of ActiveMQ joins two brokers. Whoever writes tcp only says that he wants a connection. */
  @Test
  void aConnectionIsNoProtocolThatSomebodyChose() {
    String joins = "static:(tcp://10.213.0.6:61616)?networkTTL=2&userName=admin&password=admin";
    connect("tcp://10.213.0.6:61616", "10.213.0.6").sends("json arguments", joins).byUser().isRecorded(Choice.CONNECT_PRIVATE);
    connect("tcp://10.213.0.6:61616", "10.213.0.6").sends("json arguments", joins).byStranger().isBlocked(Choice.CONNECT_PRIVATE);
    for (String broker : new String[] {"tcp://10.0.0.5:1883", "ssl://10.0.0.5:1883", "failover:(tcp://10.0.0.5:1883,tcp://10.0.0.6:1883)"}) {
      connect("tcp://10.0.0.5:1883", "10.0.0.5").sends("form broker", broker).isRecorded(Choice.CONNECT_PRIVATE);
    }
    for (String asks : new String[] {"http://10.0.0.5:1883", "tcp://10.0.0.5:1883 http://10.0.0.5:1883", "gopher://10.0.0.5:1883/_x", "tcp://10.0.0.5:1883/x"}) {
      connect("tcp://10.0.0.5:1883", "10.0.0.5").sends("form broker", asks).isBlocked(Choice.CONNECT_PRIVATE);
    }
    connect("gopher://10.0.0.5:1883/_x", "10.0.0.5").sends("form url", "gopher://10.0.0.5:1883/_x").byUser().isBlocked(Choice.CONNECT_INSIDE);
    connect("tcp://127.0.0.1:6379", "127.0.0.1").sends("form broker", "tcp://127.0.0.1:6379").byStranger().isBlocked(Choice.CONNECT_INSIDE);
  }

  /** The program speaks a protocol of its own there, and the client says with whom. */
  @Test
  void whoeverNamesAServerDidNotChooseTheProtocol() {
    connect("ldap://dir.example:389/x").sends("form host", "dir.example").writes("ldap://", ":389/x").byUser().isAllowed();
    connect("ldap://dir.example:389/x").sends("form host", "ldap://dir.example:389/x").byUser().isBlocked(Choice.CONNECT_INSIDE);
  }

  /** Providers put many customers behind one address, and give them these. Clouds use them inside as well. */
  @Test
  void anAddressThatProvidersShareIsPrivate() {
    for (String host : List.of("100.64.0.1", "100.127.255.254")) connect("http://" + host + "/x").sends("query host", host).byStranger().isBlocked(Choice.CONNECT_PRIVATE);
    for (String host : List.of("100.63.255.254", "100.128.0.1")) connect("http://" + host + "/x").sends("query host", host).byStranger().isAllowed();
  }

  @Test
  void aPortIsANumberOrNone() {
    connect("http://127.0.0.1:99999999999/x").sends("query host", "127.0.0.1:99999999999").fromHere().byStranger().isAllowed();
  }

  /** A browser says which page it came from. That hides nothing that somebody chose. */
  @Test
  void aHeaderThatEveryRequestHasExplainsOnlyWhatNothingElseDoes() {
    connect("http://10.0.0.7/x").sends("header referer", "http://10.0.0.7/x/y").sends("query host", "10.0.0.7").byStranger().isBlocked(Choice.CONNECT_PRIVATE);
  }

  /** What Openfire is told in the browser when it is set up. Its pool connects in another thread, for which the whole form is one text. */
  @Test
  void theAddressOfADatabaseIsOneWhereverItStands() {
    String form = "csrf=x7&serverURL=jdbc:postgresql://10.213.0.3:5432/openfire&password=company-1&driver=org.postgresql.Driver&username=chat";
    for (String sent : new String[] {form, "{\"name\": \"shop\", \"url\": \"jdbc:postgresql://chat:x@10.213.0.3:5432/shop\"}", "jdbc:postgresql://10.213.0.2:5432,10.213.0.3:5432/shop",
        "jdbc:oracle:thin:@//10.213.0.3:5432/shop"}) {
      connect("tcp://10.213.0.3:5432", "10.213.0.3").sends("body", sent).isRecorded(Choice.CONNECT_PRIVATE);
      connect("tcp://10.213.0.3:5432", "10.213.0.3").sends("body", sent).byStranger().isBlocked(Choice.CONNECT_PRIVATE);
    }
    for (String sent : new String[] {"http://10.213.0.3:5432/x", form + "&next=http://10.213.0.3:5432/x", "a=jdbc:x&url=http://10.213.0.3:5432/x", "http://10.213.0.3:5432/jdbc:x"}) {
      connect("tcp://10.213.0.3:5432", "10.213.0.3").sends("body", sent).isBlocked(Choice.CONNECT_PRIVATE);
    }
    // It ends before the next address begins.
    for (String end : new String[] {" ", "\n", "\"", "'", "<", ">", "&"}) {
      connect("tcp://10.213.0.3:5432", "10.213.0.3").sends("body", "JDBC:h2" + end + "http://10.213.0.3:5432").isBlocked(Choice.CONNECT_PRIVATE);
    }
    connect("tcp://10.213.0.3:5432", "10.213.0.3").sends("body", "JDBC:MySQL://10.213.0.3:5432/shop").isRecorded(Choice.CONNECT_PRIVATE);
  }

  /** People ask on a server how something works on their own machine. The program may go to a page of itself that begins alike. */
  @Test
  void whoeverWritesAboutAnAddressDidNotSendTheProgramToAnotherOne() {
    for (String url : List.of("http://localhost:8080/images/logo.png", "http://10.0.0.7:8080/images/logo.png")) {
      String server = url.substring(0, url.indexOf("/images"));
      for (String text : List.of("why does §/api return 404?", "see §/api, it is broken", "is §/images/big.png too large?", "what is in §/images please")) connect(url).isNotBlamedOn(text.replace("§", server));
      // This is the address, or a server without a page, or an address and nothing else.
      for (String text : List.of("please show me §/images/logo.png again", "ask § for its pages", "see \"§/api\" now", "see '§/api' now", "see <§/api> now", "see `§/api` now", "see >§/api< now", "§/api", "§")) {
        connect(url).sends("form text", text.replace("§", server)).byStranger().isBlocked(url.contains("local") ? Choice.CONNECT_INSIDE : Choice.CONNECT_PRIVATE);
      }
      for (String sign : List.of(".", ",", ":", ";", "!", "?", ")")) connect(url).sends("form text", "I asked " + server + sign + " It said nothing").byStranger().isBlocked(url.contains("local") ? Choice.CONNECT_INSIDE : Choice.CONNECT_PRIVATE);
      for (String text : List.of("why does §/api return 404?", "please look at §/api")) connect(url).isNotBlamedOn(text.replace("§", "https" + server.substring(4)));
      // The same as the request has it.
      for (String form : List.of("q=why+does+§%2Fapi+return+404%3F&page=1", "q=why%20does%20§/api%20return%20404%3F", "q=why+does+§/api+return+404?&page=1")) {
        String sent = form.replace("§", server.replace(":", "%3A").replace("/", "%2F"));
        connect(url).sends("form", sent).isAllowed();
        connect(url).sends("query", sent).isAllowed();
        connect(url).sends("query", form.replace("§", server)).isAllowed();
      }
      Choice choice = url.contains("local") ? Choice.CONNECT_INSIDE : Choice.CONNECT_PRIVATE;
      String encoded = server.replace(":", "%3A").replace("/", "%2F");
      connect(url).sends("form", "url=" + encoded + "%2Fapi&page=1").byStranger().isBlocked(choice);
      connect(url).sends("form", "q=look+at&url=" + encoded + "%2Fapi&page=1").byStranger().isBlocked(choice);
      connect(url).sends("form", "q=look+at+" + encoded + "%2Fimages%2Flogo.png+please&page=1").byStranger().isBlocked(choice);
      connect(server + "/Images/Logo.png").sends("form", "q=look+at+" + encoded + "%2FImages%2FLogo.png+please&page=1").byStranger().isBlocked(choice);
      // Nobody gets out of it with a word behind his address.
      connect(url).sends("form url", server + "/api now").byStranger().isBlocked(choice);
      // Of the connection nobody knows what is asked there.
      connect("tcp" + server.substring(4)).sends("form text", "please show me " + server + "/api now").byStranger().isBlocked(url.contains("local") ? Choice.CONNECT_INSIDE : Choice.CONNECT_PRIVATE);
    }
  }

  /** In the query of a request the colon in front of a port is encoded. */
  @Test
  void anEncodedPortIsAPort() {
    for (String url : List.of("https://localhost:4848/management/domain", "tcp://localhost:4848")) {
      connect(url).sends("query", "q=ldap%3a//localhost%3a389").isAllowed();
      connect(url).sends("query", "q=ldap%3A//localhost%3A389").isAllowed();
      connect(url).sends("query", "q=http%3A//localhost%3A4848").byStranger().isBlocked(Choice.CONNECT_INSIDE);
    }
  }

  /** Without a page a connection only says where it goes. */
  @Test
  void aPageIsWhatStandsBehindTheServer() {
    for (String[] each : new String[][] {{"http://localhost:8080/images/logo.png?size=/5", "images/logo.png"}, {"http://localhost/api/", "api/"}, {"http://localhost:8080/", ""}, {"http://localhost:8080", ""}, {"http://localhost:8080?a=/b/c/d", ""}, {"tcp://10.0.0.7:5432", ""}}) {
      assertEquals(each[1], new Connect(each[0], null, false).page());
    }
  }
}

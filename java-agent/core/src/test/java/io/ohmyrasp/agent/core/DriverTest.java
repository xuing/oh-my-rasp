package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.database;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** What the address of a database tells its driver. */
class DriverTest {

  /** An option ends where the driver says so, and what comes behind it is another one. */
  @Test
  void anOptionThatIsOffDoesNothing() {
    for (String url : new String[] {
        "jdbc:mysql://db/shop?autoDeserialize=false&useSSL=true", "jdbc:sqlserver://db;autoDeserialize=false;user=kim", "jdbc:mysql://(host=db,autoDeserialize=false,useSSL=true)/shop",
        "jdbc:mysql://(host=db,autoDeserialize=false)/shop", "jdbc:h2:mem:shop;INIT=;MODE=MySQL"}) {
      database(url).sends("form url", url).isAllowed();
      String on = url.replace("=false", "=true").replace("INIT=", "INIT=RUNSCRIPT FROM 'a.sql'");
      database(on).sends("form url", on).isBlocked(on.contains("INIT") ? Choice.LOAD_CODE : Choice.CHANGE_SETTINGS);
    }
  }

  /** A type has a package and a name. A file or a product may have a dot and a capital letter too. */
  @Test
  void aValueWithADotIsNotAlwaysAType() {
    for (String option : new String[] {"sslrootcert=/srv/keys/Shop.Root", "trustStore=file:/srv/keys/Shop.Keys", "ApplicationName=.Net", "user=kim.Lee@example", "currentSchema=shop.newOrders",
        "user=Jane.Doe", "user=jane.Doe", "password=a.Bc", "ApplicationName=com.example.Shop", "clientProgramName=com.example.Shop", "currentSchema=shop.Orders"}) {
      database("jdbc:postgresql://db/shop?" + option).sends("form url", "jdbc:postgresql://db/shop?" + option).isAllowed();
    }
    for (String type : new String[] {"com.example.Page", "com.example.Page5", "com.example.File_Page_", "com.example.Outer$Factory", "com.$example.Page$1", "com.example.XmlPage$Factory"}) {
      String url = "jdbc:postgresql://db/shop?sslfactory=" + type;
      database(url).sends("form url", url).isBlocked(Choice.LOAD_CODE);
    }
    // This is how somebody reaches PostgreSQL through a socket in the file system.
    for (String type : new String[] {"org.newsclub.net.unix.AFUNIXSocketFactory$FactoryArg", "com.$example.Tls12SocketFactory", "com.example.Tls_Factory"}) {
      String url = "jdbc:postgresql://db/shop?socketFactory=" + type + "&socketFactoryArg=/var/run/.s.PGSQL.5432";
      database(url).sends("form url", url).byUser().isAllowed();
    }
  }

  /** A statement may begin with a parenthesis, and one address may hold another. */
  @Test
  void anOptionIsFoundWhereverItStands() {
    for (String url : new String[] {
        "jdbc:h2:mem:shop;INIT=(SELECT CSVWRITE('report.txt', 'SELECT 1'))", "jdbc:mysql://address=(autoDeserialize=true)(host=db)/shop", "jdbc:log:url=jdbc:mysql://db/shop?autoDeserialize=true"}) {
      database(url).sends("form url", url).isBlocked(url.contains("INIT") ? Choice.LOAD_CODE : Choice.CHANGE_SETTINGS);
    }
  }

  /** Who writes the whole value of such an option decides as much as who writes its name, however many blanks he puts in front. */
  @Test
  void theValueAloneSaysWhatRuns() {
    for (String value : new String[] {"RUNSCRIPT FROM 'a.sql'", " ".repeat(2_000) + "RUNSCRIPT FROM 'a.sql'"}) {
      database("jdbc:h2:mem:shop;INIT=" + value + ";MODE=MySQL").sends("form script", value).isBlocked(Choice.LOAD_CODE);
    }
    database("jdbc:h2:mem:shop;INIT=SET SCHEMA \"red tea\";MODE=MySQL").sends("form shop", "red tea").isAllowed();
  }

  /** Each of these signs may end a name, and what stands behind it is a value up to the very end. */
  @Test
  void aThousandSettingsInOneAnotherTakeNoTime() {
    String url = "a=".repeat(300_000);
    IndexTest.assertQuick("300,000 settings", () -> database(url).sends("form url", url).isAllowed());
  }

  /** Some letters are two when they are written small. What stands behind them is still found where it is. */
  @Test
  void aLetterThatGrowsHidesNoOption() {
    for (String name : new String[] {"\u0130", "\u0130\u0130\u0130"}) {
      String url = "jdbc:h2:mem:" + name + ";INIT=RUNSCRIPT FROM 'a.sql'";
      database(url).sends("form url", url).isBlocked(Choice.LOAD_CODE);
    }
  }

  /** SQLite takes a database from another machine. Who chose that machine decides what is in it. */
  @Test
  void theProgramMayFetchADatabaseOfItsOwn() {
    String url = "jdbc:sqlite::resource:http://shop.example/a.db";
    database(url).sends("query kind", "jdbc:sqlite::resource:").writes("http://shop.example/a.db").isAllowed();
    database(url).sends("query kind", "http://shop.example/a.db").writes("jdbc:sqlite::resource:").isBlocked(Choice.LOAD_CODE);
  }

  /** The driver asks the server for the names of its alphabets and makes objects of the answer. */
  @Test
  void aDriverThatRebuildsWhatAServerSendsIsAnAttackWhoeverAsksForIt() {
    database("jdbc:mysql://db/shop?detectCustomCollations=true&autoDeserialize=true").isBlocked(Choice.KNOWN_ATTACK);
    database("jdbc:mysql://db/shop?detectCustomCollations=true").isAllowed();
  }

  /** A program may give the options to the driver beside the address. The agent asks which of them matter. */
  @Test
  void theAgentKnowsTheOptionsThatMatter() {
    assertTrue(Database.isDangerous("autoDeserialize", "true"));
    assertFalse(Database.isDangerous("user", "kim"));
  }
}

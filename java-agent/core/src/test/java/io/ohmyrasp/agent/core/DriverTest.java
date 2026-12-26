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
    for (String option : new String[] {"sslrootcert=/srv/keys/Shop.Root", "trustStore=file:/srv/keys/Shop.Keys", "ApplicationName=.Net", "user=kim.Lee@example", "currentSchema=shop.newOrders"}) {
      database("jdbc:postgresql://db/shop?" + option).sends("form url", "jdbc:postgresql://db/shop?" + option).isAllowed();
    }
    String type = "jdbc:postgresql://db/shop?sslfactory=com.example.Page";
    database(type).sends("form url", type).isBlocked(Choice.LOAD_CODE);
  }

  /** Each of these signs may end a name, and what stands behind it is a value up to the very end. */
  @Test
  void aThousandSettingsInOneAnotherTakeNoTime() {
    String url = "a=".repeat(16_000);
    IndexTest.assertQuick("16,000 settings", () -> database(url).sends("form url", url).isAllowed());
  }

  /** Some letters are two when they are written small. What stands behind them is still found where it is. */
  @Test
  void aLetterThatGrowsHidesNoOption() {
    for (String name : new String[] {"\u0130", "\u0130\u0130\u0130"}) {
      String url = "jdbc:h2:mem:" + name + ";INIT=RUNSCRIPT FROM 'a.sql'";
      database(url).sends("form url", url).isBlocked(Choice.LOAD_CODE);
    }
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

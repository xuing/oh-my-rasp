package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.assign;
import static io.ohmyrasp.agent.core.Seen.create;

import org.junit.jupiter.api.Test;

/** What data may name in a program: a property, or a type. */
class PropertyTest {

  /** Every object leads to its class, and from there to the loader of all classes and to everything else in the server. */
  @Test
  void aFormFieldMayNotLeadOutOfItsObject() {
    for (String path : new String[] {
        "class.name", "user.class.name", "user[class].name", "user['class'].name", "user[\"class\"].name", "class[name]", "user.classLoader.urls", "user.ClassLoader.urls", "user.protectionDomain.codeSource"}) {
      assign(path).sends("form " + path, "x").sends("name", path).isBlocked(Choice.CHANGE_SETTINGS);
    }
    for (String path : new String[] {"user.name", "user.class", "schoolclass.name", "user['first name']"}) assign(path).sends("name", path).isAllowed();
  }

  @Test
  void whoeverNamesThePackageHasNotNamedTheType() {
    create("java.util.Date").sends("query package", "java.util.").isRecorded(Choice.CREATE_TYPE);
    for (String sent : new String[] {"Date", "java.util.Date"}) create("java.util.Date").sends("query type", sent).isBlocked(Choice.CREATE_TYPE);
  }
}

package io.ohmyrasp.agent.observe;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.LinkedHashSet;
import java.util.List;
import org.junit.jupiter.api.Test;

class SettingsTest {

  @Test
  void placesAreTakenFromEveryKindOfFile() {
    assertPlaces("""
        spring:
          security:
            issuer-uri: http://localhost:8080/realms/shop
          datasource:
            username: id
            url: jdbc:postgresql://db:5432/shop
        """, "http://localhost:8080/realms/shop", "jdbc:postgresql://db:5432/shop");
    assertPlaces("sso.url=https\\://sso.example/login\ngit=/usr/bin/git # local", "https://sso.example/login", "/usr/bin/git");
    assertPlaces("<param-value>/srv/shop/files</param-value><url>http://10.0.0.5/x?a=1</url>", "/srv/shop/files", "http://10.0.0.5/x?a");
    assertPlaces("{\"home\": \"/opt/shop/data\", \"port\": 8080, \"sso\": \"https:\\/\\/sso.example\\/login\"}", "/opt/shop/data", "https://sso.example/login");
  }

  @Test
  void aListOfPathsIsManyPlaces() {
    assertPlaces("/usr/local/bin:/usr/bin:/bin:/opt/java/bin", "/usr/local/bin", "/usr/bin", "/opt/java/bin");
  }

  @Test
  void wordsAreNoPlaces() {
    assertPlaces("id 127.0.0.1 localhost /tmp true whoami cat");
  }

  private static void assertPlaces(String text, String... expected) {
    var found = new LinkedHashSet<String>();
    Settings.addPlaces(text, found);
    assertEquals(List.of(expected), List.copyOf(found));
  }
}

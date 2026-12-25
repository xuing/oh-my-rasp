package io.ohmyrasp.agent.observe;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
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

  private static Set<String> secrets(String name, String value) {
    var found = new HashSet<String>();
    Settings.addSecrets(name, value, found);
    return found;
  }

  @Test
  void aSecretIsKnownByItsName() {
    assertEquals(Set.of("Zx81-shop-7731"), secrets("xxl.job.accessToken", "Zx81-shop-7731"));
    assertEquals(Set.of("Zx81-shop-7731"), secrets("SHOP_API_KEY", "Zx81-shop-7731"));
    assertEquals(Set.of(), secrets("shop.token.header", "X-Shop-Token"));
    assertEquals(Set.of(), secrets("shop.name", "Zx81-shop-7731"));
    for (String file : List.of("xxl.job.accessToken=Zx81-shop-7731\nport=8080", "job:\n  access-token: 'Zx81-shop-7731' # for the scheduler\n",
        "{\"accessToken\" : \"Zx81-shop-7731\", \"port\": 1}", "<property name=\"accessToken\" value=\"Zx81-shop-7731\"/>", "<token>Zx81-shop-7731</token>")) {
      assertEquals(Set.of("Zx81-shop-7731"), secrets(null, file), file);
    }
  }

  @Test
  void whatEverybodyKnowsIsNoSecret() {
    assertEquals(Set.of(), secrets("xxl.job.accessToken", "default_token"));
    assertEquals(Set.of(), secrets("nacos.core.auth.plugin.nacos.token.secret.key", "SecretKey012345678901234567890123456789012345678901234567890123456789"));
    assertEquals(Set.of(), secrets("spring.datasource.password", "root"));
    assertEquals(Set.of(), secrets("xxl.job.accessToken", "${XXL_JOB_TOKEN}"));
  }

  private static void assertPlaces(String text, String... expected) {
    var found = new LinkedHashSet<String>();
    Settings.addPlaces(text, found);
    assertEquals(List.of(expected), List.copyOf(found));
  }
}

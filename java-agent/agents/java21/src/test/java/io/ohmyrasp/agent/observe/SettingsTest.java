package io.ohmyrasp.agent.observe;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.ohmyrasp.agent.core.Connect;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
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
    assertServers("url: jdbc:postgresql://db:5432/shop # since 12:30\nport:8080\nallow=10.0.0.5:9200,Search.example:9200\nsso: https://sso.example/login\nbackup: 10.0.0.6",
        "tcp://db:5432", "tcp://port:8080", "tcp://10.0.0.5:9200", "tcp://search.example:9200", "tcp://sso.example:443");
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
    assertEquals(Set.of("4f9c1e7a-8b02-4d6e-93a5"), secrets("xxl.job.accessToken", "4f9c1e7a-8b02-4d6e-93a5"));
    assertEquals(Set.of("4f9c1e7a-8b02-4d6e-93a5"), secrets("SHOP_API_KEY", "4f9c1e7a-8b02-4d6e-93a5"));
    assertEquals(Set.of(), secrets("shop.token.header", "X-Shop-Token"));
    assertEquals(Set.of(), secrets("shop.name", "4f9c1e7a-8b02-4d6e-93a5"));
    for (String file : List.of("xxl.job.accessToken=4f9c1e7a-8b02-4d6e-93a5\nport=8080", "job:\n  access-token: '4f9c1e7a-8b02-4d6e-93a5' # for the scheduler\n",
        "{\"accessToken\" : \"4f9c1e7a-8b02-4d6e-93a5\", \"port\": 1}", "<property name=\"accessToken\" value=\"4f9c1e7a-8b02-4d6e-93a5\"/>", "<token>4f9c1e7a-8b02-4d6e-93a5</token>")) {
      assertEquals(Set.of("4f9c1e7a-8b02-4d6e-93a5"), secrets(null, file), file);
    }
  }

  /** The first line is what the settings of HertzBeat hold. Whoever wrote the name of the product in a header was let in. */
  @Test
  void whatSomebodyCanGuessIsNoSecret() {
    for (String value : List.of("hertzbeat", "your-password", "YOUR_API_KEY_HERE", "taosdata", "sign-name:", "table-config:", "==get===[admin]", "^_^password^_^",
        "default_token", "changeit", "powerjob123", "Zx81-shop-7731", "MySecretPassword123456", "my-scheduler-token-2024", "http://10.0.0.5:8080")) {
      assertEquals(Set.of(), secrets("shop.password", value), value);
      assertEquals(Set.of(), secrets(null, "password: " + value), value);
    }
    for (String value : List.of("550e8400-e29b-41d4-a716-446655440000", "9c1185a5c5e9fc54612808977ee8f548", "q3Zt7Kp0Vx2LmW9sR4uB1cYe", "7Yh3kLq9Zp2+Vd8/xW5tR1nB6mC0sJ4gF7uE3aQ9iK0=")) {
      assertEquals(Set.of(value), secrets("shop.token", value), value);
    }
  }

  @Test
  void whatEverybodyKnowsIsNoSecret() {
    assertEquals(Set.of(), secrets("nacos.core.auth.plugin.nacos.token.secret.key", "SecretKey012345678901234567890123456789012345678901234567890123456789"));
    assertEquals(Set.of(), secrets("spring.datasource.password", "root"));
    assertEquals(Set.of(), secrets("xxl.job.accessToken", "${XXL_JOB_TOKEN}"));
  }

  private static void assertPlaces(String text, String... expected) {
    var found = new LinkedHashSet<String>();
    Settings.addPlaces(text, found, new HashSet<>());
    assertEquals(List.of(expected), List.copyOf(found));
  }

  private static void assertServers(String text, String... expected) {
    var found = new HashSet<Connect>();
    Settings.addPlaces(text, new HashSet<>(), found);
    assertEquals(Arrays.stream(expected).map(server -> new Connect(server, null, false)).collect(Collectors.toSet()), found);
  }
}

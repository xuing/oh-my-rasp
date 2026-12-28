package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.fake.FakeResponse;
import io.ohmyrasp.agent.runtime.Installation;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** The rules about one product, one bug or one kind of client, and what a server answers. */
class NamedRulesTest extends ProgramTest {
  @AfterEach
  void reset() {
    System.clearProperty("ohmyrasp.spark.submitRole");
    System.clearProperty("ohmyrasp.yarn.submitRole");
  }

  private static String basic(String login) {
    return "Basic " + Base64.getEncoder().encodeToString(login.getBytes(StandardCharsets.UTF_8));
  }

  /** What a library does with a token, to make one as well as to check one: it signs the first two parts. */
  private static String sign(String algorithm, String secret, String parts) throws Exception {
    Mac mac = Mac.getInstance("HmacSHA" + algorithm);
    var key = new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), mac.getAlgorithm());
    mac.init(key);
    OhMyRaspHooks.beforeSign(mac, key);
    byte[] signature = mac.doFinal(parts.getBytes(StandardCharsets.UTF_8));
    OhMyRaspHooks.afterSign(signature, mac);
    return parts + '.' + Base64.getUrlEncoder().withoutPadding().encodeToString(signature);
  }

  /** Somebody else makes a token, where nobody looks. */
  private static String forge(String algorithm, String secret, String parts) throws Exception {
    Mac mac = Mac.getInstance("HmacSHA" + algorithm);
    mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), mac.getAlgorithm()));
    return parts + '.' + Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(parts.getBytes(StandardCharsets.UTF_8)));
  }

  @ParameterizedTest
  @CsvSource(nullValues = "-", value = {
      "/nacos/v1/auth/users,                Nacos-Server,       request_internal_identity",
      "/nacos/v1/auth/users,                nacos-server/2.0,   request_internal_identity",
      "/nacos/v1/cs/ops/data/removal,       Nacos-Server,       -",
      "/nacos/v1/cs/configs,                Nacos-Server,       -",
      "/nacos/v1/auth/users,                nacos-server-check, -",
      "/nacos/v1/auth/users,                Mozilla/5.0,        -"})
  void nobodyMayCallHimselfAServerOfNacos(String path, String agent, String rule) {
    serve(FakeRequest.get(path).header("User-Agent", agent), () -> {});
    assertEquals(rule == null ? List.of() : List.of(rule + " block"), events());
  }

  @ParameterizedTest
  @CsvSource({"256", "384", "512"})
  void aTokenSignedWithAPublishedSecretIsNobodys(String algorithm) throws Exception {
    String published = "FXQXbJtbCLxODc6tGci732pkH1cyf8Qg";
    String parts = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4i" + algorithm;
    String own = "a secret of this installation, which nobody has read about, and which is long";
    serve(FakeRequest.get("/graphs").header("Authorization", "Bearer " + forge(algorithm, own, parts)), () -> allowed(() -> sign(algorithm, own, parts)));
    assertEquals(List.of(), events());
    serve(FakeRequest.get("/graphs").header("Authorization", "Bearer " + forge(algorithm, published, parts)), () -> refused(() -> sign(algorithm, published, parts)));
    assertEquals(List.of("request_default_jwt_secret block"), events());

    // An installation that kept the published secret still gives out tokens and takes them back.
    String[] token = new String[1];
    serve(FakeRequest.get("/login?user=anna"), () -> token[0] = sign(algorithm, published, parts + "own"));
    serve(FakeRequest.get("/graphs?token=" + token[0]), () -> allowed(() -> sign(algorithm, published, parts + "own")));
    assertEquals(1, events().size());
  }

  @Test
  void membersOfAClusterMaySignForEachOtherWithTheSecretTheyWereDeliveredWith() throws Exception {
    String published = "SecretKey012345678901234567890123456789012345678901234567890123456789";
    serve(FakeRequest.get("/nacos/v1/cs/configs?accessToken=" + forge("256", published, "eyJ.nacos")), () -> allowed(() -> sign("256", published, "eyJ.nacos")));
    assertEquals(List.of("request_default_jwt_secret log"), events());
  }

  @Test
  void aDeliveredPasswordIsWrittenDownAndNeverStopped() {
    serve(FakeRequest.get("/manager/html").header("Authorization", basic("tomcat:tomcat")), () -> {});
    assertEquals(List.of("request_default_credential log"), events());
    var form = FakeRequest.form("/console/login").with("j_username", "WebLogic").with("j_password", "weblogic");
    serve(form, form::getParameterMap);
    assertEquals(2, events().size());

    serve(FakeRequest.get("/manager/html").header("Authorization", basic("tomcat:s3cret")), () -> {});
    serve(FakeRequest.get("/shop").header("Authorization", basic("tomcat:tomcat")), () -> {});
    serve(FakeRequest.get("/manager/html").header("Authorization", "Basic ?"), () -> {});
    assertEquals(2, events().size());
  }

  @Test
  void scannersOnlyInterestWhoeverAsksForThem() {
    var scan = FakeRequest.get("/find").header("User-Agent", "sqlmap/1.8");
    serve(scan, () -> {});
    assertEquals(List.of(), events());
    Installation.hasPolicy("block", "{\"algorithm\":\"request_scanner\",\"action\":\"log\"}");
    serve(scan, () -> {});
    assertEquals(List.of("request_scanner log"), events());
    serve(FakeRequest.get("/find").header("User-Agent", "Mozilla/5.0"), () -> {});
    assertEquals(1, events().size());
  }

  // ---- Who may have a cluster run something ----

  /** The part of a servlet request that knows the roles of the user. */
  public interface Roles {
    boolean isUserInRole(String role);
  }

  @Test
  void onlyTheRoleThatTheInstallationNamesMaySubmitWork() {
    Roles nobody = role -> false;
    Roles submitter = "submitter"::equals;
    allowed(() -> OhMyRaspHooks.beforeSparkSubmitDispatch(true, nobody, Roles.class));
    System.setProperty("ohmyrasp.spark.submitRole", "submitter");
    System.setProperty("ohmyrasp.yarn.submitRole", "submitter");
    refused(() -> OhMyRaspHooks.beforeSparkSubmitDispatch(true, nobody, Roles.class));
    refused(() -> OhMyRaspHooks.afterYarnSubmitPrepared(new Object(), nobody, Roles.class));
    assertEquals(List.of("request_remote_job_submission block", "request_remote_job_submission block"), events());
    allowed(() -> OhMyRaspHooks.beforeSparkSubmitDispatch(true, submitter, Roles.class));
    allowed(() -> OhMyRaspHooks.beforeSparkSubmitDispatch(false, nobody, Roles.class));
    allowed(() -> OhMyRaspHooks.afterYarnSubmitPrepared(null, nobody, Roles.class));
  }

  @Test
  void aFilterThatFoundTheTokenWrongMayNotGoOn() {
    var request = FakeRequest.get("/de2api/user?token=canary-17");
    serve(request, () -> {
      allowed(() -> OhMyRaspHooks.beforeDataEaseFilterContinuation(null, request));
      refused(() -> OhMyRaspHooks.beforeDataEaseFilterContinuation("SignatureVerificationException", request));
    });
    assertEquals(List.of("request_jwt_verification_failure block"), events());
    assertFalse(log().contains("canary-17"), log());
  }

  // ---- Bugs of the platform and of libraries ----

  private static void decode(String text, boolean isUrl, boolean isMime) {
    byte[] bytes = text.getBytes(StandardCharsets.US_ASCII);
    OhMyRaspHooks.beforeBase64Decode(bytes, 0, bytes.length, isUrl, isMime);
  }

  @Test
  void aTextThatMakesTheDecoderReadBeforeItsInputIsNotDecoded() {
    String block = "A".repeat(64);
    for (String rest : List.of("A=", "A==", "AA=")) refused(() -> decode(block + rest, false, false));
    refused(() -> decode(block + "-_=", true, false));
    int refused = events().size();
    assertEquals(4, refused);
    // Every text that is written right, and what the other decoder of the platform takes care of.
    for (String good : List.of(block, block + "AA==", block + "AAA=", block + "AA", "AA=")) allowed(() -> decode(good, false, false));
    allowed(() -> decode(block + "-_=", false, false));
    allowed(() -> decode(block + "AA=", false, true));
    assertEquals(refused, events().size());
  }

  @Test
  void aPageThatShowsABeanDoesNotAskItForItsText() {
    var bean = new Object() {
      @Override
      public String toString() {
        throw new AssertionError("asked");
      }
    };
    assertInstanceOf(String.class, OhMyRaspHooks.jmxAttributeDisplayReceiver(bean));
    assertEquals(17, OhMyRaspHooks.jmxAttributeDisplayReceiver(17));
    assertTrue(OhMyRaspHooks.enforceElasticLz4Bounds());
    // Whoever only wants to watch gets the program as it is.
    Installation.is("{\"mode\":\"monitor\"}");
    assertSame(bean, OhMyRaspHooks.jmxAttributeDisplayReceiver(bean));
    assertFalse(OhMyRaspHooks.enforceElasticLz4Bounds());
  }

  @Test
  void aStreamOfObjectsMayNotBringAGadget() {
    var guard = DeserializationGuard.INSTANCE;
    var gadget = assertDoesNotThrow(() -> Class.forName("com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl"));
    assertTrue(guard.rejects(gadget, null));
    assertEquals(List.of("create_type block"), events());
    assertFalse(guard.rejects(java.util.HashMap.class, null));
    assertFalse(guard.rejects(gadget.arrayType(), null), "nothing of it is made yet");
    assertFalse(guard.rejects(null, null));
    Installation.is("{\"mode\":\"monitor\"}");
    assertFalse(guard.rejects(gadget, null));
    assertEquals(List.of("create_type block", "create_type monitor"), events());
  }

  // ---- What the server answers ----

  private static final String CARD = "{\"card\":\"4111 1111 1111 1111\"}";

  private void answers(FakeResponse answer, String text) {
    Object entered = OhMyRaspHooks.enterRequest(FakeRequest.get("/me"), answer);
    try {
      answer.write(text.substring(0, 12));
      answer.write(text.substring(12));
      OhMyRaspHooks.beforeResponseFlush();
    } finally {
      OhMyRaspHooks.exitRequest(entered);
    }
  }

  @Test
  void anAnswerWithTheNumbersOfPeopleIsStoppedForWhoeverAsksForThat() {
    answers(new FakeResponse("application/json"), CARD);
    assertEquals(List.of(), events());

    Installation.hasPolicy("block", "{\"algorithm\":\"response_dataLeak\",\"action\":\"block\"}");
    refused(() -> answers(new FakeResponse("application/json; charset=UTF-8"), CARD));
    refused(() -> answers(new FakeResponse("text/html"), "<p>Call me: +86 13800138000</p>"));
    refused(() -> answers(new FakeResponse("application/problem+xml"), "<id>       11010519491231002X</id>"));
    assertEquals(3, events().size());
    for (String kind : List.of("Bank Card", "Mobile Number", "Identity Card")) assertTrue(log().contains("\"kind\":\"" + kind + "\""), log());
    // The time and how long it took have as many digits as a card.
    String told = log().replaceAll("\"timestamp\":\"[^\"]*\"|\"latency_us\":\\d+", "");
    assertFalse(told.contains("4111") || told.contains("13800138000") || told.contains("110105"), told);

    // The program does not send an answer off by itself. The server does when the request is over.
    Object entered = OhMyRaspHooks.enterRequest(FakeRequest.get("/me"), new FakeResponse("application/json"));
    var answer = CARD.getBytes(StandardCharsets.UTF_8);
    OhMyRaspHooks.observeResponseBytes(answer, 0, answer.length);
    refused(() -> OhMyRaspHooks.exitRequest(entered));
    assertFalse(OhMyRaspHooks.currentRequest().active());
    assertEquals(4, events().size());

    // The agent was away for a moment, and did not see that the program took this back.
    Object away = OhMyRaspHooks.enterRequest(FakeRequest.get("/me"), new FakeResponse("application/json"));
    OhMyRaspHooks.observeResponseBytes(answer, 0, answer.length);
    HooksActiveListener.turnOff();
    HooksActiveListener.turnOn();
    allowed(() -> OhMyRaspHooks.exitRequest(away));

    allowed(() -> answers(new FakeResponse("application/json"), CARD.replace("1111 1111\"", "1111 1112\"")));
    allowed(() -> answers(new FakeResponse("text/csv"), CARD));
    allowed(() -> answers(new FakeResponse("image/png"), CARD));
    // Of a long answer only the beginning is looked at, and what is left of a time there looks like the number of a phone.
    String long_ = "{\"rows\":\"" + "a,".repeat(32_757) + "\",\"at\":";
    for (int i = 0; i < 14; i++) {
      String before = long_.substring(i);
      allowed(() -> answers(new FakeResponse("application/json"), before + "1700000000000}"));
    }
    assertEquals(4, events().size());
  }
}

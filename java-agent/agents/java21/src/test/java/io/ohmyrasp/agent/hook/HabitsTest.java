package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.observe.Habits;
import io.ohmyrasp.agent.observe.Login;
import java.net.InetSocketAddress;
import java.net.URL;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.springframework.security.core.context.SecurityContextHolder;

/** What the program asks its database all day, nobody has to answer for who writes some of the same words. */
class HabitsTest extends ProgramTest {
  /** The words of a file that no code of the program holds, as MyBatis reads them. */
  private static final String LIST = "select * from orders where 1=1 and name = ?";

  /** The program does {@code work} when it has read {@code request}. */
  private void does(FakeRequest request, Executable work) {
    serve(request, () -> {
      request.getParameter("text");
      work.execute();
    });
  }

  private void asks(FakeRequest request, String statement) {
    does(request, () -> OhMyRaspHooks.beforeSql(new Object(), statement));
  }

  private static FakeRequest writes(String text) {
    return FakeRequest.form("/notes").with("text", text);
  }

  @Test
  void somebodyMayWriteAboutTheStatementsOfTheProgram() {
    String note = "Why do programs say where 1=1 there?";
    refused(() -> asks(writes(note), LIST));
    asks(writes("Hello"), LIST);
    allowed(() -> asks(writes(note), LIST));
    assertEquals(List.of("query_grammar block"), events());
    // The program asks the same about somebody else.
    asks(writes("Hello"), "select * from bills where 1=1 and state = 7");
    allowed(() -> asks(writes(note), "select * from bills where 1=1 and state = 8"));
    // This is another statement.
    refused(() -> asks(writes("7 or 1=1"), "select * from bills where 1=1 and state = 7 or 1=1"));
  }

  /** A thousand long templates would take more memory than most programs have to spare. */
  @Test
  void aFewLongTextsTakeTheRoomOfManyShortOnes() {
    assertTrue(Habits.isNews("a plum"));
    assertFalse(Habits.isNews("a plum"));
    for (String letter : List.of("a", "b", "c", "d")) assertTrue(Habits.isNews(letter.repeat(1 << 20)));
    assertFalse(Habits.isNews("d".repeat(1 << 20)));
    assertTrue(Habits.isNews("a plum"));
  }

  @Test
  void whatWasRefusedIsNoHabit() {
    String attack = "select * from orders where id = 7 or 2=2";
    for (int i = 0; i < 2; i++) refused(() -> asks(writes("7 or 2=2"), attack));
    assertEquals(List.of("query_grammar block", "query_grammar block"), events());
  }

  /** He gets the answer, and nobody let him in. */
  @Test
  void whoeverSendsAWholeStatementAsksForIt() {
    String statement = "select name, password from users";
    asks(writes("Hello"), statement);
    byStranger(() -> refused(() -> asks(writes(statement), statement)));
  }

  /** The program does {@code work} for somebody whom it did not let in. */
  private static void byStranger(Executable work) {
    Login.defined(SecurityContextHolder.class.getClassLoader(), SecurityContextHolder.class.getName().replace('.', '/'));
    try {
      SecurityContextHolder.login = new SecurityContextHolder.AnonymousAuthenticationToken(true);
      allowed(work);
    } finally {
      SecurityContextHolder.login = null;
    }
  }

  /** A pool went to the database when the program started, and goes there again while somebody writes about it. */
  @Test
  void somebodyMayNameThePlacesOfTheProgram() {
    Executable first = () -> OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress("localhost", 5439));
    allowed(first);
    byStranger(() -> {
      does(writes("It runs on localhost, too"), () -> allowed(first));
      // Nobody but him wants to go there.
      does(writes("localhost"), () -> refused(() -> OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress("localhost", 5438))));
      does(writes("http://localhost:5439/tables"), () -> refused(() -> OhMyRaspHooks.beforeUrlOpen(new URL("http://localhost:5439/tables"))));
    });
    assertEquals(List.of("connect_inside block", "connect_inside block"), events());
  }

  /** A stranger looks for the word, and then the program goes to its own database for the first time. He meant that one only if he said its port. */
  @Test
  void aStrangerMayLookForLocalhost() throws Exception {
    for (String said : List.of("localhost", "localhost:5441")) {
      String page = "/search?q=" + said;
      InetSocketAddress client = DeploymentsTest.arrives("192.0.2.1", "POST " + page + " HTTP/1.1\nHost: shop\n\n", new byte[0]);
      byStranger(() -> serve(FakeRequest.form(page).from(client.getHostString(), client.getPort()), () -> {}));
      Executable goes = () -> OhMyRaspHooks.beforeConnect(new Object(), new InetSocketAddress("localhost", said.equals("localhost") ? 5440 : 5441));
      DeploymentsTest.elsewhere(said.equals("localhost") ? goes : () -> refused(goes));
    }
    assertEquals(List.of("connect_inside block"), events());
  }

  /** For somebody who is only served, and before that by a timer. */
  @Test
  void somebodyMayNameTheCommandsOfTheProgram() {
    allowed(() -> start("hostname"));
    byStranger(() -> {
      does(writes("hostname"), () -> allowed(() -> start("hostname")));
      for (int i = 0; i < 2; i++) does(writes("hostname -f"), () -> refused(() -> start("hostname", "-f")));
    });
    assertEquals(List.of("start_program block", "start_program block"), events());
  }

  /** The program may do that to show a list, and then whoever logs in as {@code *} would be everybody. */
  @Test
  void aDirectoryIsAskedForEverybodyOnlyByTheProgram() {
    serve(FakeRequest.get("/users"), () -> OhMyRaspHooks.beforeQuery("LDAP", "(uid=*)"));
    FakeRequest login = writes("*");
    refused(() -> serve(login, () -> OhMyRaspHooks.beforeQuery("LDAP", "(uid=" + login.getParameter("text") + ")")));
  }
}

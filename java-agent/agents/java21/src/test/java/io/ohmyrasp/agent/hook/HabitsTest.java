package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.ohmyrasp.agent.fake.FakeRequest;
import io.ohmyrasp.agent.observe.Login;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.context.SecurityContextHolder;

/** What the program asks its database all day, nobody has to answer for who writes some of the same words. */
class HabitsTest extends ProgramTest {
  /** The words of a file that no code of the program holds, as MyBatis reads them. */
  private static final String LIST = "select * from orders where 1=1 and name = ?";

  private void asks(FakeRequest request, String statement) {
    serve(request, () -> {
      request.getParameter("text");
      OhMyRaspHooks.beforeSql(new Object(), statement);
    });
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
    Login.defined(SecurityContextHolder.class.getClassLoader(), SecurityContextHolder.class.getName().replace('.', '/'));
    try {
      SecurityContextHolder.login = new SecurityContextHolder.AnonymousAuthenticationToken(true);
      refused(() -> asks(writes(statement), statement));
    } finally {
      SecurityContextHolder.login = null;
    }
  }

  /** The program may do that to show a list, and then whoever logs in as {@code *} would be everybody. */
  @Test
  void aDirectoryIsAskedForEverybodyOnlyByTheProgram() {
    serve(FakeRequest.get("/users"), () -> OhMyRaspHooks.beforeQuery("LDAP", "(uid=*)"));
    FakeRequest login = writes("*");
    refused(() -> serve(login, () -> OhMyRaspHooks.beforeQuery("LDAP", "(uid=" + login.getParameter("text") + ")")));
  }
}

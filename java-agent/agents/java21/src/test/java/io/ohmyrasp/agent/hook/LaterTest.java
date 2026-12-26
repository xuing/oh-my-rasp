package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.ohmyrasp.agent.fake.FakeRequest;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Somebody sends a program or writes about one, and the server runs something later, in another thread or for somebody else. */
class LaterTest extends ProgramTest {
  @TempDir Path directory;
  private int files;

  /** A message comes in, and its login has let {@code user} in when there is one. */
  private void sends(String user, String page, String type, byte[] body) throws Exception {
    InetSocketAddress client = DeploymentsTest.arrives("192.0.2.1", "POST " + page + " HTTP/1.1\nHost: shop\nContent-Type: " + type + "\nContent-Length: " + body.length + "\n\n", body);
    serve(FakeRequest.form(page).from(client.getHostString(), client.getPort()).user(user), () -> {});
  }

  /** The server that has the code tells of a change, and of what people wrote about it. */
  private void tells(String message) throws Exception {
    sends(null, "/github-webhook/", "application/json", ("{\"commits\":[{\"message\":\"" + message + "\"}]}").getBytes(StandardCharsets.UTF_8));
  }

  /** A build server writes the script of a job into a new file each time, and has a shell run that. */
  private void builds(String script) throws Exception {
    Path file = directory.resolve("jenkins" + files++ + ".sh");
    byte[] text = script.getBytes(StandardCharsets.UTF_8);
    OhMyRaspHooks.beforeWrite(file.toString());
    OhMyRaspHooks.beforeContent(file.toString(), text);
    Files.write(file, text);
    start("/bin/sh", "-xe", file.toString());
  }

  /** Whoever changes how a program is built names the command, and right after that it runs. */
  @Test
  void whoeverWritesAboutTheCommandsOfABuildDoesNotStopIt() throws Exception {
    String known = "npm ci\nnpm test\n";
    DeploymentsTest.elsewhere(() -> builds(known));
    tells("npm ci");
    DeploymentsTest.elsewhere(() -> builds(known));
    tells("Run cargo update before the tests");
    DeploymentsTest.elsewhere(() -> builds("cargo update\ncargo test\n"));
    assertEquals(List.of(), events());
    // This is all that he sent, and nobody has run it before.
    tells("bundle update; bundle clean");
    DeploymentsTest.elsewhere(() -> refused(() -> builds("bundle update; bundle clean\nbundle exec rake\n")));
    assertEquals(List.of("write_code block"), events());
  }

  /** A person may write a script that a timer starts again and again. That is one thing to hear of. */
  @Test
  void aJobIsToldOnce() throws Exception {
    String script = "tar -czf /backup/plums.tgz /srv/plums\ndate\n";
    sends("ann", "/job/plums", "text/plain", script.getBytes(StandardCharsets.UTF_8));
    for (int i = 0; i < 3; i++) DeploymentsTest.elsewhere(() -> builds(script));
    assertEquals(List.of("run_script log"), events());
  }
}

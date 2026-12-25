import java.util.Collections;
import java.util.List;

/** Libraries that start a program without the platform. */
public final class Programs {
  private Programs() {}

  static final class NuProcess extends Starter {
    @Override
    String start(List<String> command) throws Exception {
      com.zaxxer.nuprocess.NuProcessBuilder builder = new com.zaxxer.nuprocess.NuProcessBuilder(command);
      builder.setProcessListener(new com.zaxxer.nuprocess.NuAbstractProcessHandler() {});
      same(0, builder.start().waitFor(20, java.util.concurrent.TimeUnit.SECONDS));
      return null;
    }
  }

  static final class NuProcessThatWaits extends Starter {
    @Override
    String start(List<String> command) {
      com.zaxxer.nuprocess.NuProcessBuilder builder = new com.zaxxer.nuprocess.NuProcessBuilder(command);
      builder.setProcessListener(new com.zaxxer.nuprocess.NuAbstractProcessHandler() {});
      builder.run();
      return null;
    }
  }

  static final class Posix extends Starter {
    @Override
    String start(List<String> command) {
      jnr.posix.POSIX posix = jnr.posix.POSIXFactory.getNativePOSIX();
      long started = posix.posix_spawnp(command.get(0), Collections.<jnr.posix.SpawnFileAction>emptyList(), command, Collections.<String>emptyList());
      posix.waitpid(started, new int[1], 0);
      return null;
    }
  }

  static final class JRuby extends Starter {
    @Override
    String start(List<String> command) {
      org.jruby.embed.ScriptingContainer ruby = new org.jruby.embed.ScriptingContainer(org.jruby.embed.LocalContextScope.SINGLETHREAD);
      ruby.put("words", command.toArray(new String[0]));
      String script = "system(*words.to_a)";
      same(true, ruby.runScriptlet(script));
      return script;
    }
  }
}

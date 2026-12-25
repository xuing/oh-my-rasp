package io.ohmyrasp.agent.core;

import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * What the arguments of a command mean: which one names the program, and which ones are themselves code.
 *
 * @param program the index of the argument that names the program
 * @param script the index of the first argument that holds code, or -1
 * @param lastScript the index of the last one; the Windows command interpreter joins all that follow
 * @param language what the code is written in, or null
 */
record CommandLine(List<String> argv, int program, int script, int lastScript, Language language) {

  /**
   * Programs that only start another one, named by the first argument that is neither an option nor an assignment. Each with
   * its options that take a value.
   */
  private static final Map<String, List<String>> LAUNCHERS = table("""
      env -u -C
      nohup
      setsid
      sudo -u -g -h -p -C -r -t
      nice -n
      ionice -c -n
      stdbuf -i -o -e
      time -f -o
      """);

  private static final List<String> POSIX_SHELLS = List.of("sh", "bash", "dash", "ash", "ksh", "zsh");

  /** Interpreters, each with the options whose value is a program text. */
  private static final Map<String, List<String>> INTERPRETERS = table("""
      python -c
      perl -e -E
      ruby -e
      node -e --eval -p --print
      php -r
      lua -e
      groovy -e
      osascript -e
      powershell -c -command -ec -encodedcommand
      pwsh -c -command -ec -encodedcommand
      """);

  /** Options of common programs that start another program, or write a file the caller names. */
  private static final Map<String, List<String>> OPTIONS = table("""
      git --upload-pack --receive-pack --exec -c --config --config-env --ext-diff --output --open-files-in-pager -O
      hg --config --debugger
      svn --config-option --diff-cmd --diff3-cmd --editor-cmd
      ssh -o -F -S
      scp -o -F -S
      sftp -o -F -S
      rsync -e --rsh --rsync-path
      tar --checkpoint-action --to-command -I --use-compress-program --rsh-command -F --info-script --new-volume-script
      zip -T -TT --unzip-command
      find -exec -execdir -ok -okdir -delete -fprint -fprintf -fls
      curl -o -O --output --remote-name -K --config -T --upload-file
      wget -O --output-document --use-askpass --post-file -i --input-file -e --execute
      java -javaagent -agentpath -agentlib -XX:OnError -XX:OnOutOfMemoryError -jar -cp -classpath
      sort --compress-program -o --output
      split --filter
      tcpdump -z -w
      nmap --script -oN -oG -oX
      gcc -wrapper -specs
      make -f --file --eval
      openssl -engine -config
      gs -c -sOutputFile -dNOSAFER
      mysql -e --execute --pager
      psql -c --command -f --file -o --output
      sendmail -C -X -O
      chrome --gpu-launcher --renderer-cmd-prefix --utility-cmd-prefix --browser-subprocess-path
      chromium --gpu-launcher --renderer-cmd-prefix --utility-cmd-prefix --browser-subprocess-path
      """);

  static CommandLine of(List<String> argv) {
    int program = 0;
    while (program + 1 < argv.size() && LAUNCHERS.get(name(argv.get(program))) instanceof List<String> valued) {
      program++;
      while (program + 1 < argv.size() && (argv.get(program).startsWith("-") || argv.get(program).indexOf('=') > 0)) {
        program = Math.min(argv.size() - 1, program + (valued.contains(argv.get(program)) ? 2 : 1));
      }
    }
    String name = argv.isEmpty() ? "" : name(argv.get(program));
    int last = argv.size() - 1;
    if (POSIX_SHELLS.contains(name)) {
      for (int i = program + 1; i < last && argv.get(i).startsWith("-"); i++) {
        // -c may be one letter of a group, as in -lc. What follows the options is the script.
        if (argv.get(i).startsWith("--") || argv.get(i).indexOf('c') < 0) continue;
        int script = i + 1;
        while (script < last && argv.get(script).startsWith("-")) script++;
        return new CommandLine(argv, program, script, script, Language.SHELL);
      }
    } else if (name.equals("cmd")) {
      for (int i = program + 1; i < last; i++) {
        String option = argv.get(i).toLowerCase(Locale.ROOT);
        if (option.equals("/c") || option.equals("/k") || option.equals("/r")) {
          return new CommandLine(argv, program, i + 1, last, Language.WINDOWS_SHELL);
        }
      }
    } else if (interpreter(name) instanceof List<String> options) {
      for (int i = program + 1; i < last; i++) {
        if (options.contains(argv.get(i).toLowerCase(Locale.ROOT))) {
          return new CommandLine(argv, program, i + 1, i + 1, name.startsWith("p") && name.contains("sh") ? Language.SHELL : Language.EXPRESSION);
        }
      }
    }
    return new CommandLine(argv, program, -1, -1, null);
  }

  /** The file that holds the code, or null when the command holds it, or none is known. */
  String file() {
    if (script >= 0 || argv.isEmpty()) return null;
    String path = argv.get(program);
    String name = name(path);
    if (!POSIX_SHELLS.contains(name) && interpreter(name) == null) return path.indexOf('/') < 0 && path.indexOf('\\') < 0 ? null : path;
    for (int i = program + 1; i < argv.size(); i++) if (!argv.get(i).startsWith("-")) return argv.get(i);
    return null;
  }

  boolean isScript(int index) {
    return script >= 0 && script <= index && index <= lastScript;
  }

  boolean runsCode(String option) {
    return runsCode(name(argv.get(program)), option);
  }

  /** Whether {@code option} makes {@code program} start another program or write a file that the caller names. */
  static boolean runsCode(String program, String option) {
    List<String> options = OPTIONS.get(name(program));
    if (options == null) options = interpreter(name(program));
    if (options == null || !option.startsWith("-")) return false;
    int equals = option.indexOf('=');
    String word = equals < 0 ? option : option.substring(0, equals);
    for (String dangerous : options) {
      // The value of a one-letter option may follow it directly.
      if (word.equals(dangerous) || dangerous.length() == 2 && option.startsWith(dangerous)) return true;
    }
    return false;
  }

  private static List<String> interpreter(String name) {
    List<String> options = INTERPRETERS.get(name);
    if (options != null) return options;
    // A version may follow the name, as in python3.12.
    int end = name.length();
    while (end > 0 && (Character.isDigit(name.charAt(end - 1)) || name.charAt(end - 1) == '.')) end--;
    return INTERPRETERS.get(name.substring(0, end));
  }

  /** The program's name without its directory and without the suffix Windows adds. */
  private static String name(String path) {
    String name = path.substring(Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\')) + 1).toLowerCase(Locale.ROOT);
    return name.endsWith(".exe") ? name.substring(0, name.length() - 4) : name;
  }

  private static Map<String, List<String>> table(String lines) {
    var table = new HashMap<String, List<String>>();
    for (String line : lines.split("\n")) {
      List<String> words = List.of(line.split(" "));
      table.put(words.get(0), words.subList(1, words.size()));
    }
    return Map.copyOf(table);
  }
}

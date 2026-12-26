package io.ohmyrasp.agent.core;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * What the words of a command mean: which one names the program, and which ones are themselves code.
 *
 * @param program the number of the word that names the program
 * @param option the number of the word that says that code follows, or -1 when there is none or nobody has to say so
 * @param script the number of the first word that holds code, or -1
 * @param from where the code begins in that word, which is behind an option in {@code --command=id}
 * @param lastScript the number of the last one; some programs join all that follow
 * @param language what the code is written in, or null
 * @param known the programs whose options we know, and the number of the word that names each first
 */
record CommandLine(List<String> words, int program, int option, int script, int from, int lastScript, Language language, Map<String, Integer> known) {
  /** Nobody has more words than this in front of the shell that he starts. */
  private static final int SEARCHED = 32;

  /**
   * Programs that run what stands behind them, which is another program or code in one of our languages, and how to find it.
   * An option that takes a value stands here as it is. Behind an equals sign is one that says that the code follows, and
   * behind a less-than sign one that says that the name of a file follows. A star stands for another word that comes first. A
   * plus sign says that the code needs no option, two dots that it goes on to the end, a tilde that the options may stand
   * anywhere, and an ampersand that each letter of one is an option. The words of a shell start a program too.
   */
  private static final Map<String, Runner> RUNNERS = read("""
      PROGRAM nohup,setsid,busybox,command,builtin,if,then,elif,else,fi,while,until,do,done,esac,!,{,}
      PROGRAM env -u -C
      PROGRAM sudo -u -g -h -p -C -r -t
      PROGRAM doas -u -C
      PROGRAM nice -n
      PROGRAM ionice -c -n
      PROGRAM stdbuf -i -o -e
      PROGRAM time -f -o
      PROGRAM timeout * -s -k
      PROGRAM flock * -w -E
      PROGRAM chroot *
      PROGRAM xargs -n -I -L -P -s -d -a
      PROGRAM exec -a
      SHELL sh,bash,dash,ash,ksh,mksh,zsh,rbash,fish,csh,tcsh & =-c -o +o -O +O --rcfile --init-file
      SHELL source,.
      SHELL eval + ..
      SHELL watch + .. -n
      SHELL ssh + .. * -b -c -D -E -e -F -I -i -J -L -l -m -O -o -p -Q -R -S -W -w
      SHELL su,runuser,script ~ =-c =--command
      SHELL rsync ~ =-e =--rsh
      SHELL zip ~ =-TT =--unzip-command
      SHELL tar ~ =-I =--use-compress-program =--to-command
      SHELL split ~ =--filter
      WINDOWS_SHELL cmd .. =/c =/k =/r
      POWERSHELL powershell + .. =-c =-command =-e =-ec =-encodedcommand <-f <-file -ex -ep -executionpolicy -w -windowstyle -v -version -inputformat -outputformat
      POWERSHELL pwsh .. =-c =-command =-e =-ec =-encodedcommand <-f <-file -ex -ep -executionpolicy -w -windowstyle -v -version -inputformat -outputformat
      SCRIPT_HASH awk,gawk,mawk,nawk + <-f -F -v
      SCRIPT_HASH python =-c -W -X
      SCRIPT_HASH perl =-e =-E -I -M
      SCRIPT_HASH ruby =-e -I -r -C
      SCRIPT_HASH gnuplot,rscript,r =-e
      SCRIPT node =-e =--eval =-p =--print -r --require --import
      SCRIPT php =-r -d -c
      SCRIPT lua,osascript =-e -l
      SCRIPT groovy =-e -cp -classpath
      """);

  /** Options of common programs that start another program, or write a file the caller names. */
  private static final Map<String, List<String>> OPTIONS = Map.copyOf(table("""
      git --upload-pack --receive-pack --exec -c --config --config-env --ext-diff --output --open-files-in-pager -O
      hg --config --debugger
      svn --config-option --diff-cmd --diff3-cmd --editor-cmd
      ssh -o -F -S
      scp -o -F -S
      sftp -o -F -S
      rsync -e --rsh --rsync-path
      tar --checkpoint-action --to-command -I --use-compress-program --rsh-command -F --info-script --new-volume-script
      zip -T --unzip-command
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
      """));

  static CommandLine of(List<String> words) {
    int program = 0;
    for (int next = 0; next < words.size(); ) {
      program = next;
      // The variables that are set for a program stand in front of it.
      while (program + 1 < words.size() && isAssignment(words.get(program))) program++;
      Runner known = runner(words.get(program));
      next = known != null && known.language == null ? known.behind(words, program).word : words.size();
    }
    int last = words.size() - 1;
    for (int at = program; at < Math.min(last, program + SEARCHED); at++) {
      Runner known = runner(words.get(at));
      if (known == null || known.language == null || at > program && !isInstalled(words.get(at))) continue;
      Behind behind = known.behind(words, at);
      // A word such as script may also be what another program looks for.
      boolean isRun = at == program || !known.has("~");
      boolean isCode = (behind.says == Runner.CODE || behind.says > 0) && isRun || at == program && known.has("+") && behind.says == Runner.NOTHING;
      if (isCode && behind.word <= last) return new CommandLine(words, program, behind.option, behind.word, Math.max(0, behind.says), known.has("..") ? last : behind.word, known.language, known(words, program));
    }
    return new CommandLine(words, program, -1, -1, 0, -1, null, known(words, program));
  }

  private static Map<String, Integer> known(List<String> words, int program) {
    var known = new HashMap<String, Integer>();
    for (int i = program; i < words.size(); i++) {
      String name = name(words.get(i));
      if (OPTIONS.containsKey(name) || RUNNERS.containsKey(name) && RUNNERS.get(name).has("~")) known.putIfAbsent(name, i);
    }
    return known;
  }

  /** Whether it only says {@code done} or {@code else}, or another word that starts nothing by itself. */
  boolean isWordOfShell() {
    Runner known = runner(words.get(program));
    return known != null && known.language == null;
  }

  /** The script from word number {@code begin} to {@code end}, without the option that may stand in the first one. */
  String script(int begin, int end) {
    return String.join(" ", words.subList(begin, end)).substring(begin == script && begin < end ? from : 0);
  }

  /** The file that holds the code, or null when the command holds it, or none is known. */
  String file() {
    if (script >= 0 || words.isEmpty()) return null;
    String path = words.get(program);
    Runner known = runner(path);
    if (known == null) return path.indexOf('/') < 0 && path.indexOf('\\') < 0 ? null : path;
    int file = known.behind(words, program).word;
    return file < words.size() ? words.get(file) : null;
  }

  /** What the file is written in that holds the code. */
  Language fileLanguage() {
    Runner known = runner(words.get(program));
    Language language = known != null ? known.language : Places.scriptLanguage(words.get(program));
    return language != null ? language : Language.SHELL;
  }

  boolean isScript(int index) {
    return script >= 0 && script <= index && index <= lastScript;
  }

  /** Whether somebody may decide something by word number {@code index}. */
  boolean matters(int index) {
    return index <= program || isScript(index) || isOption(index);
  }

  /**
   * Whether the part of {@code word}, which is number {@code index}, has a program run code or write a file that the caller
   * names. It is an option then, or sets a variable in front of the program. Two commands may begin alike and name different files.
   */
  boolean runsCode(int index, String word, Part part) {
    if (index < program) return Start.runsCode(word, part);
    return part.from() == 0 && isOption(index) && !part.isOfAnotherPath(word);
  }

  private boolean isOption(int index) {
    String option = words.get(index);
    for (Map.Entry<String, Integer> each : known.entrySet()) {
      if (each.getValue() >= index) continue;
      Runner runner = RUNNERS.get(each.getKey());
      // The last one counts that says what to run.
      if (runner != null && runner.has("~") && runner.isOption(option) && runner.meaning(option) > 0) return true;
      for (String dangerous : OPTIONS.getOrDefault(each.getKey(), List.of())) if (isOption(option, dangerous)) return true;
    }
    return false;
  }

  private static boolean isOption(String word, String option) {
    if (word.length() < 2 || word.charAt(0) != '-') return false;
    int end = option.length();
    if (word.startsWith(option) && (word.length() == end || "=:".indexOf(word.charAt(end)) >= 0)) return true;
    // A long option may be cut short.
    int equals = word.indexOf('=') < 0 ? word.length() : word.indexOf('=');
    if (equals > 3 && option.startsWith("--") && option.startsWith(word.substring(0, equals))) return true;
    // One of a single letter may stand behind others, and its value follows it directly.
    for (int i = 1; end == 2 && i < word.length() && Character.isLetter(word.charAt(i)); i++) if (word.charAt(i) == option.charAt(1)) return true;
    return false;
  }

  /**
   * @param says what the options announce that stand in front of word number {@code word}, or where the code begins in it
   * @param option the number of the one that does, or -1
   */
  private record Behind(int word, int says, int option) {}

  /** @param options what each option announces, and the signs that say something about the program */
  private record Runner(Language language, Map<String, Integer> options) {
    static final int NOTHING = 0;
    static final int VALUE = -1;
    static final int CODE = -2;
    static final int FILE = -3;

    boolean has(String sign) {
      return options.containsKey(sign);
    }

    boolean isOption(String word) {
      return word.length() > 1 && ("-+".indexOf(word.charAt(0)) >= 0 || word.charAt(0) == '/' && language == Language.WINDOWS_SHELL);
    }

    /** The first word behind number {@code at} that belongs to no option, or that holds code. */
    Behind behind(List<String> words, int at) {
      int others = has("*") ? 1 : 0;
      int says = NOTHING;
      int option = -1;
      for (at++; at < words.size(); at++) {
        String word = words.get(at);
        if (!isOption(word)) {
          if (says != NOTHING || !has("~") && others-- == 0) break;
          continue;
        }
        int here = at;
        for (String each : has("&") && !word.startsWith("--") ? letters(word) : List.of(word)) {
          int meaning = meaning(each);
          if (meaning > 0) return new Behind(at, meaning, at);
          if (meaning == VALUE) {
            at++;
          } else if (meaning != NOTHING) {
            says = meaning;
            option = here;
          }
        }
      }
      return new Behind(Math.min(at, words.size()), says, option);
    }

    private static List<String> letters(String word) {
      var letters = new ArrayList<String>();
      for (int i = 1; i < word.length(); i++) letters.add("" + word.charAt(0) + word.charAt(i));
      return letters;
    }

    /** What the option announces, or where the code begins when that follows in the same word. */
    int meaning(String word) {
      boolean isForWindows = language == Language.WINDOWS_SHELL || language == Language.POWERSHELL;
      String option = isForWindows ? Index.fold(word) : word;
      if (options.containsKey(option)) return options.get(option);
      if (option.length() > 2 && (option.startsWith("--") || language == Language.POWERSHELL)) {
        // A long option may be cut short.
        int equals = option.indexOf('=');
        String name = equals < 0 ? option : option.substring(0, equals);
        for (Map.Entry<String, Integer> each : options.entrySet()) if (each.getKey().startsWith(name)) return equals < 0 ? each.getValue() : each.getValue() == CODE ? equals + 1 : NOTHING;
        return NOTHING;
      }
      // Several of a single letter may stand together. What the last one takes follows there, or is the next word.
      for (int i = 1; i < option.length(); i++) {
        Integer meaning = options.get("" + option.charAt(0) + option.charAt(i));
        if (meaning != null) return i == option.length() - 1 ? meaning : meaning == CODE ? i + 1 : NOTHING;
      }
      return NOTHING;
    }
  }

  /** What is known of the program at {@code path}, or null. */
  private static Runner runner(String path) {
    return RUNNERS.get(name(path));
  }

  /** Whether a word behind another program may name one to start, and not a directory that is called like it. Programs lie where they are looked for. */
  private static boolean isInstalled(String path) {
    int slash = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'));
    return slash < 0 || path.startsWith("bin", slash - 3) || path.regionMatches(true, path.length() - 4, ".exe", 0, 4);
  }

  /** Whether the word sets a variable, as in {@code LANG=C}. */
  private static boolean isAssignment(String word) {
    int end = 0;
    while (end < word.length() && Part.isWordCharacter(word.charAt(end))) end++;
    return end > 0 && word.startsWith("=", end);
  }

  /** The program's name without its directory, the suffix that Windows adds and the version that may follow it, as in {@code python3.12}. */
  private static String name(String path) {
    String name = Places.name(Index.fold(path));
    int end = name.endsWith(".exe") ? name.length() - 4 : name.length();
    while (end > 1 && (Character.isDigit(name.charAt(end - 1)) || name.charAt(end - 1) == '.')) end--;
    return name.substring(0, end);
  }

  private static Map<String, Runner> read(String lines) {
    var runners = new HashMap<String, Runner>();
    for (String line : lines.split("\n")) {
      String[] words = line.split(" ");
      var options = new LinkedHashMap<String, Integer>();
      for (int i = 2; i < words.length; i++) {
        int meaning = words[i].startsWith("=") ? Runner.CODE : words[i].startsWith("<") ? Runner.FILE : Runner.VALUE;
        options.put(meaning == Runner.VALUE ? words[i] : words[i].substring(1), meaning);
      }
      var runner = new Runner(words[0].equals("PROGRAM") ? null : Language.valueOf(words[0]), options);
      for (String name : words[1].split(",")) runners.put(name, runner);
    }
    return Map.copyOf(runners);
  }

  private static Map<String, List<String>> table(String lines) {
    var table = new HashMap<String, List<String>>();
    for (String line : lines.split("\n")) {
      List<String> words = List.of(line.split(" "));
      table.put(words.get(0), words.subList(1, words.size()));
    }
    return table;
  }
}

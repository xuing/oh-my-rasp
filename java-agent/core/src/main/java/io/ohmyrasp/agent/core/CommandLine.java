package io.ohmyrasp.agent.core;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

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
  /** Programs lie where they are looked for. */
  private static final Pattern INSTALLED = Pattern.compile("(?s)(?:.*bin/)?[^/]*|.*\\.exe");
  /** Sets a variable, as {@code LANG=C} does. */
  private static final Pattern ASSIGNMENT = Pattern.compile("\\w+=");

  /**
   * Programs that run what stands behind them, which is another program or code in one of our languages, and how to find it.
   * An option that takes a value stands here as it is. Behind an equals sign is one that says that the code follows, and
   * behind a less-than sign one that says that the name of a file follows. A star stands for another word that comes first. A
   * plus sign says that the code needs no option, two dots that it goes on to the end, a tilde that the options may stand
   * anywhere, and an ampersand that each letter of one is an option. The words of a shell start a program too.
   */
  private static final Map<String, List<String>> RUNNERS = table("""
      nohup,setsid,busybox,command,builtin,if,then,elif,else,fi,while,until,do,done,esac,!,{ PROGRAM
      env PROGRAM -u -C
      sudo PROGRAM -u -g -h -p -C -r -t
      doas PROGRAM -u -C
      nice PROGRAM -n
      ionice PROGRAM -c -n
      stdbuf PROGRAM -i -o -e
      time PROGRAM -f -o
      timeout PROGRAM * -s -k
      flock PROGRAM * -w -E
      chroot PROGRAM *
      xargs PROGRAM -n -I -L -P -s -d -a
      exec PROGRAM -a
      sh,bash,dash,ash,ksh,mksh,zsh,rbash,fish,csh,tcsh SHELL & =-c -o +o -O +O --rcfile --init-file
      source,. SHELL
      eval SHELL + ..
      watch SHELL + .. -n
      ssh SHELL + .. * -b -c -D -E -e -F -I -i -J -L -l -m -O -o -p -Q -R -S -W -w
      su,runuser,script SHELL ~ =-c =--command
      rsync SHELL ~ =-e =--rsh
      zip SHELL ~ =-TT =--unzip-command
      tar SHELL ~ =-I =--use-compress-program =--to-command
      split SHELL ~ =--filter
      cmd WINDOWS_SHELL .. =/c =/k =/r
      powershell POWERSHELL + .. =-command =-ec =-encodedcommand <-file -ep -executionpolicy -windowstyle -version -inputformat -outputformat
      pwsh POWERSHELL .. =-command =-ec =-encodedcommand -ep -executionpolicy -windowstyle -version -inputformat -outputformat
      awk,gawk,mawk,nawk SCRIPT_HASH + <-f -F -v
      python SCRIPT_HASH =-c -W -X
      perl SCRIPT_HASH =-e =-E -I -M
      ruby SCRIPT_HASH =-e -I -r -C
      gnuplot,rscript,r SCRIPT_HASH =-e
      node JAVASCRIPT =-e =--eval =-p =--print -r --require --import
      php SCRIPT =-r -d -c
      lua,osascript SCRIPT =-e -l
      groovy SCRIPT =-e -cp -classpath
      """);

  /** Options of common programs that start another program, or write a file the caller names. */
  private static final Map<String, List<String>> OPTIONS = table("""
      git --upload-pack --receive-pack --exec -c --config-env --ext-diff --output --open-files-in-pager -O
      hg --config --debugger
      svn --config-option --diff-cmd --diff3-cmd --editor-cmd
      ssh -o -F -S
      scp -o -F -S
      sftp -o -F -S
      su,runuser,script -c --command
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
      """);

  /** What find looks for stands behind one of these, whatever that looks like. */
  private static final List<String> TESTS = List.of("-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex", "-lname", "-ilname", "-user", "-group", "-newer");

  static CommandLine of(List<String> words) {
    int program = 0;
    for (int next = 0; next < words.size(); ) {
      program = next;
      // The variables that are set for a program stand in front of it.
      while (program + 1 < words.size() && ASSIGNMENT.matcher(words.get(program)).lookingAt()) program++;
      Runner known = runner(words.get(program));
      next = known != null && known.language == null ? known.behind(words, program).word : words.size();
    }
    int last = words.size() - 1;
    for (int at = program; at < Math.min(words.size(), program + SEARCHED); at++) {
      Runner known = runner(words.get(at));
      if (known == null || at > program && !isInstalled(words.get(at))) continue;
      Behind behind = known.behind(words, at);
      // A word such as script may also be what another program looks for.
      boolean isRun = at == program || !known.has("~");
      boolean isCode = behind.says == '=' && isRun || at == program && known.has("+") && behind.says == ' ';
      if (isCode && behind.word <= last) return new CommandLine(words, program, behind.option, behind.word, behind.from, known.has("..") ? last : behind.word, known.language, known(words, program));
    }
    return new CommandLine(words, program, -1, -1, 0, -1, null, known(words, program));
  }

  private static Map<String, Integer> known(List<String> words, int program) {
    var known = new HashMap<String, Integer>();
    for (int i = program; i < words.size(); i++) {
      String name = name(words.get(i));
      if (OPTIONS.containsKey(name)) known.putIfAbsent(name, i);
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
    return String.join(" ", words.subList(begin, end)).substring(begin == script ? from : 0);
  }

  /** The file that holds the code, or null when the command holds it, or none is known. */
  String file() {
    if (script != -1 || words.isEmpty()) return null;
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
    return script <= index && index <= lastScript;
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
    String word = words.get(index);
    for (Map.Entry<String, Integer> each : known.entrySet()) {
      Option option = each.getValue() < index ? new Runner(null, OPTIONS.get(each.getKey())).option(word) : null;
      // What somebody sends may begin with a dash and say something else. A setting of Git has a value.
      boolean isAnother = option == null || option.name.length() == 2 && !word.substring(1, option.value).chars().allMatch(Character::isLetter)
          || each.getKey().equals("git") && option.name.equals("-c") && word.length() > 2 && !word.contains("=");
      if (!isAnother && !isName(each.getKey(), words.subList(each.getValue() + 1, index))) return true;
    }
    return false;
  }

  /** Whether {@code program} takes the word behind {@code before} for a name, because that stands behind two dashes or one of the tests of find. */
  private static boolean isName(String program, List<String> before) {
    if (!program.equals("find")) return before.contains("--");
    boolean isName = false;
    for (String word : before) isName = !isName && TESTS.contains(word);
    return isName;
  }

  /** @param value where its value begins in the word that it stands in, which is the end when that is the next word */
  private record Option(String name, int value) {}

  /**
   * @param word the first word that belongs to no option, or that holds code
   * @param says the sign of the option in front of it, or a blank
   * @param from where the code begins in it
   * @param option the number of that option, or -1
   */
  private record Behind(int word, char says, int from, int option) {}

  /** @param options the options of a program and the signs that say something about it, as the table has them */
  private record Runner(Language language, List<String> options) {

    boolean has(String sign) {
      return options.contains(sign);
    }

    private boolean isOption(String word) {
      return word.length() > 1 && ("-+".indexOf(word.charAt(0)) >= 0 || word.charAt(0) == '/' && language == Language.WINDOWS_SHELL);
    }

    /** What follows word number {@code at}. */
    Behind behind(List<String> words, int at) {
      int others = has("*") ? 1 : 0;
      char says = ' ';
      int last = -1;
      for (at++; at < words.size(); at++) {
        String word = language == null ? words.get(at) : language.plain(words.get(at));
        if (!isOption(word)) {
          if (says != ' ' || !has("~") && others-- == 0) break;
          continue;
        }
        int here = at;
        boolean isEachLetter = has("&") && !word.startsWith("--");
        for (String each : isEachLetter ? word.substring(1).chars().mapToObj(c -> "" + word.charAt(0) + (char) c).collect(Collectors.toList()) : List.of(word)) {
          Option option = option(each);
          if (option == null) continue;
          char sign = option.name.charAt(0);
          if (option.value < each.length()) {
            if (sign == '=') return new Behind(at, sign, option.value, at);
          } else if ("=<".indexOf(sign) < 0) {
            at++;
          } else {
            says = sign;
            last = here;
          }
        }
      }
      return new Behind(Math.min(at, words.size()), says, 0, last);
    }

    /** The option that the word is, as the table has it, or null. */
    Option option(String word) {
      if (word.isEmpty()) return null;
      boolean isPowershell = language == Language.POWERSHELL;
      String written = isPowershell || language == Language.WINDOWS_SHELL ? Index.fold(word) : word;
      boolean isLong = written.startsWith("--");
      String given = written.split("=", 2)[0];
      Option first = null;
      for (String option : options) {
        String name = "=<".indexOf(option.charAt(0)) < 0 ? option : option.substring(1);
        // A long option may be cut short, and in PowerShell any other.
        boolean isShort = (isLong && given.length() > 2 || isPowershell) && name.startsWith(given);
        if (isShort || name.length() > 2 && name.equals(given)) return new Option(option, Math.min(written.length(), given.length() + 1));
        if (language == null && written.startsWith(name + ':')) return new Option(option, name.length());
        // Several of a single letter may stand together. What the last one takes follows there, or is the next word.
        boolean isLetter = !isPowershell && !isLong && name.length() == 2 && name.charAt(0) == written.charAt(0);
        int at = isLetter ? written.indexOf(name.charAt(1), 1) : -1;
        if (at != -1 && (first == null || at < first.value)) first = new Option(option, at + 1);
      }
      return first;
    }
  }

  /** What is known of the program at {@code path} that runs others, or null. */
  private static Runner runner(String path) {
    List<String> known = RUNNERS.get(name(path));
    return known == null ? null : new Runner(known.get(0).equals("PROGRAM") ? null : Language.valueOf(known.get(0)), known.subList(1, known.size()));
  }

  /** Whether a word behind another program may name one to start, and not a directory that is called like it. */
  private static boolean isInstalled(String path) {
    return INSTALLED.matcher(Index.fold(path)).matches();
  }

  /** The program's name without its directory, the suffix that Windows adds and the version that may follow it, as in {@code python3.12}. */
  private static String name(String path) {
    String name = Places.name(Index.fold(path));
    int end = name.endsWith(".exe") ? name.length() - 4 : name.length();
    while (end > 1 && (Character.isDigit(name.charAt(end - 1)) || name.charAt(end - 1) == '.')) end--;
    return name.substring(0, end);
  }

  /** Each line has the names of programs, and what is known of them. */
  private static Map<String, List<String>> table(String lines) {
    var table = new HashMap<String, List<String>>();
    for (String line : lines.split("\n")) {
      List<String> words = List.of(line.split(" "));
      for (String name : words.get(0).split(",")) table.put(name, words.subList(1, words.size()));
    }
    return table;
  }
}

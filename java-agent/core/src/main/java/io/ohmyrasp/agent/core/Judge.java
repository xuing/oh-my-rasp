package io.ohmyrasp.agent.core;

import java.util.List;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.function.BiPredicate;

/**
 * The detection algorithm. Every operation is cut into parts by who wrote them; each part decided something;
 * {@link Choice} says whether that author may decide it.
 */
public final class Judge {
  private final Observation seen;
  private final Operation operation;
  /** What is being served, or null. */
  private final Request request;
  private final boolean isServed;
  /** Which part of a text nobody has to answer for. */
  private final BiPredicate<String, Part> isExcused;
  /** Who sent it, once that was asked. */
  private Request.Caller caller;

  private Judge(Observation seen, boolean isServed, BiPredicate<String, Part> isExcused) {
    this.seen = seen;
    this.isServed = isServed;
    this.isExcused = isExcused;
    operation = seen.operation();
    request = seen.request();
  }

  public static Verdict judge(Observation seen) {
    Verdict verdict = isNobodys(seen) ? Verdict.NOTHING : new Judge(seen, true, (text, part) -> false).verdict();
    return verdict.choice() != null && seen.isBrought() ? Verdict.NOTHING : verdict;
  }

  /** Whether it can be seen at once that nobody from outside decided anything. That is so for nearly all that a program does. */
  private static boolean isNobodys(Observation seen) {
    Operation operation = seen.operation();
    Request request = seen.request();
    if (operation.isHarmless(request)) return true;
    if (operation.isKnownAttack()) return false;
    if (seen.isRoutine()) return request == null || !operation.mayBeRepeatedBy(request);
    // Where nobody can explain something grave, a person should look at it. And what is being interpreted may be the client's word as well.
    boolean isOpen = operation.whole() instanceof Choice whole && whole.when(Author.UNKNOWN) == Action.ALLOW && whole.when(Author.CONTENT) == Action.ALLOW;
    return request != null && isOpen && !operation.mayBeDecidedBy(request) && !(seen.content() instanceof Content content && content.outside());
  }

  private Verdict verdict() {
    // The strings in the program's code are expensive to collect. They can only take decisions away from the others,
    // so they are not needed when nobody else decided anything.
    boolean matters = request != null && operation.isGrave();
    Verdict verdict = look(matters, (text, i) -> Part.split(text, i, seen, false));
    if (verdict.action() != Action.ALLOW) verdict = look(matters, (text, i) -> Part.split(text, i, seen, true));
    // Nobody that we know wrote it. A name out of a database looks like that, and so does what a client sent in a form that
    // we cannot read. When it matters what is about to happen, a person should look at it, unless the program let the client in,
    // or is one of two on this machine that speak a language of their own with each other.
    if (verdict.author() == Author.UNKNOWN && (caller() == Request.Caller.LET_IN || caller() == Request.Caller.PEER && request.from() == Request.From.HERE)) {
      verdict = look(false, (text, i) -> Part.split(text, i, seen, true));
    }
    verdict = lookAtEach(verdict);
    // Nobody's text was found. The operation itself may still have been chosen by data.
    Choice whole = operation.whole();
    if (verdict.action() != Action.BLOCK && whole != null && whole.when(Author.CONTENT) == Action.BLOCK && nobodyNames(seen)) {
      String all = String.join(" ", operation.texts());
      verdict = stronger(verdict, whole, new Part(seen.content() instanceof Content content ? content.author() : Author.CONTENT, 0, all.length(), null, null), all);
    }
    if (verdict.action() == Action.BLOCK || !operation.isKnownAttack()) return verdict;
    String all = String.join(" ", operation.texts());
    return new Verdict(Action.BLOCK, Choice.KNOWN_ATTACK, Author.UNKNOWN, all, 0, all.length(), null);
  }

  /**
   * The longest text explains a part best, so a client could hide what it decided behind a longer text that decides nothing, or
   * that it may say. Nothing that it adds may make it look better. So each value has a say of its own, too.
   */
  private Verdict lookAtEach(Verdict verdict) {
    if (verdict.action() == Action.BLOCK || request == null) return verdict;
    Verdict each = look(false, (text, i) -> Part.each(text, i, seen));
    return verdict.choice() == null || each.action().compareTo(verdict.action()) > 0 ? each : verdict;
  }

  /** Whom this is done for. The program has to look that up, so it is asked once, and only when something depends on it. */
  private Request.Caller caller() {
    // Without a request, nobody from outside is there.
    if (caller == null) caller = request == null ? Request.Caller.LET_IN : request.caller();
    return caller;
  }

  /**
   * What the client that sent {@code request} decides in {@code operation}. When a server hands its work from thread to
   * thread, what was sent is all that tells whose work it is.
   *
   * @param isServed whether this thread is busy with the request
   */
  public static Verdict asked(Request request, Operation operation, boolean isServed) {
    return asked(request, operation, isServed, (text, part) -> false);
  }

  /** @param isExcused whether somebody who may said that part of a text of the operation, too */
  public static Verdict asked(Request request, Operation operation, boolean isServed, BiPredicate<String, Part> isExcused) {
    if (!operation.mayBeDecidedBy(request)) return Verdict.NOTHING;
    var seen = new Observation.Known(operation, List.of(), Set.of(), request, null, List.of(), List.of(), false);
    var judge = new Judge(seen, isServed, isExcused);
    return judge.lookAtEach(judge.look(false, (text, i) -> Part.split(text, i, seen, false)));
  }

  /** Whether the program's own code holds what makes the file run: its suffix, or the whole path. */
  private boolean isInCode() {
    int telling = operation instanceof UseFile file && file.isPage() ? 1 : 0;
    for (String literal : seen.literals()) if (literal.endsWith(operation.texts().get(telling)) && operation.mayComeFrom(telling, literal)) return true;
    return false;
  }

  /**
   * @param tellsUnknown whether to report what nobody can explain
   * @param parts the parts of each text, by its number
   */
  private Verdict look(boolean tellsUnknown, BiFunction<String, Integer, List<Part>> parts) {
    Verdict strongest = Verdict.NOTHING;
    List<String> texts = operation.texts();
    if (isServed && request != null && operation.given() instanceof Choice given) {
      strongest = stronger(strongest, given, new Part(Author.OUTSIDE, 0, texts.get(0).length(), null, null), texts.get(0));
    }
    for (int i = 0; i < texts.size(); i++) {
      if (!operation.matters(i)) continue;
      String text = texts.get(i);
      Verdict here = Verdict.NOTHING;
      for (Part part : parts.apply(text, i)) {
        // The program may decide everything.
        if (part.author() == Author.PROGRAM || part.author() == Author.UNKNOWN && !tellsUnknown) continue;
        Choice choice = isServed ? operation.decidedBy(i, part) : operation.decidedElsewhere(i, part, request.bringsFile());
        if (choice == null && tellsUnknown && part.author() == Author.OUTSIDE && part.isWordOf(text)) {
          // Somebody used the same word, and nobody knows who wrote it here.
          part = new Part(Author.UNKNOWN, part.from(), part.to(), null, null);
          choice = operation.decidedBy(i, part);
        }
        if (choice != null && !isExcused.test(text, part)) here = stronger(here, choice, part, text);
      }
      // The first text says what is done, as the path of a file does. What else is known of it says less.
      if (strongest.choice() == null || here.weighs(strongest) > 0) strongest = here;
    }
    return strongest;
  }

  private Verdict stronger(Verdict before, Choice choice, Part part, String text) {
    Action action = choice.when(part.author());
    if (part.author() == Author.UNKNOWN) {
      // A program does not write itself a way out of its directory.
      if (Places.climbs(text.substring(part.from(), part.to()))) action = Action.RECORD;
      // Only behind very much else can a client hide what it wrote. So that much makes it answer for what nobody can explain.
      if ((action != Action.ALLOW || choice == Choice.RUN_SCRIPT) && request.isCut()) action = Action.BLOCK;
    }
    if (action == Action.ALLOW || isByChance(part) && seen.isUsual()) return before;
    if (action == Action.BLOCK) action = asUsual(choice, part, text);
    // What somebody else decided is kept, also when he may. Of two parts that weigh the same, the longer one says more: in
    // files/../../etc/passwd the first slash is in the request too.
    var verdict = new Verdict(action, choice, part.author(), text, part.from(), part.to(), part.place());
    int weighs = verdict.weighs(before);
    if (weighs == 0) weighs = part.to() - part.from() - (before.to() - before.from());
    return before.choice() != null && weighs <= 0 ? before : verdict;
  }

  /** Whether nobody has to answer for the part when the program does the same without being asked. Somebody may only have said a word of it. */
  private boolean isByChance(Part part) {
    return part.author() == Author.UNKNOWN || part.author() == Author.OUTSIDE && part.known() != null && !operation.isAsked(part);
  }

  /** What is an attack when a stranger does it, and the ordinary use of a product when others do. */
  private Action asUsual(Choice choice, Part part, String text) {
    // Who handed in the script that is at work, when it says this, or else who is being served.
    Content sent = seen.content() instanceof Content content && content.outside() && (part.known() == null || content.holds(text.substring(part.from(), part.to()))) ? content : null;
    Request.Caller caller = sent != null && sent.by() != null ? sent.by() : caller();
    boolean letIn = caller == Request.Caller.LET_IN;
    boolean isStranger = caller == Request.Caller.STRANGER;
    boolean isPeer = caller == Request.Caller.PEER;
    boolean isHere = request != null && request.from() == Request.From.HERE;
    // Running code is what a script engine is for. A product that runs its own scripts, or offers an engine to the
    // people it let in, does what it was built to do. A stranger's request has no business there.
    boolean isScript = seen.content() instanceof Content content && content.kind() == Content.Kind.SCRIPT;
    if (isScript && part.author() == Author.CONTENT) return request == null ? Action.ALLOW : Action.RECORD;
    // Whoever writes the pages of a wiki asks it for what they show. And one part of a product runs what the other sends it.
    if ((letIn || isPeer && isHere) && sent != null && (isScript || choice == Choice.QUERY_GRAMMAR)) return Action.RECORD;
    // What people whom the program let in have sent before is how they set it up. A page that one of them wrote is no setting.
    boolean isSetting = letIn && sent == null && part.author() == Author.OUTSIDE && request != null && request.isAnswered();
    return switch (choice) {
      // Members of a cluster tell each other where they are. When all run on one machine, that is where they are. Products
      // are told the names of their mail server and their database, and many of those run on the same machine too. The
      // program says there what it says to every server, unless it was told that as well.
      case CONNECT_INSIDE -> isHere && !Address.choosesProtocol(text, part) ? Action.ALLOW
          : isSetting || operation instanceof Connect to && (!isStranger && !to.isWritten(part) || to.isOpenTo(request, part)) ? Action.RECORD : Action.BLOCK;
      // A client in the same network could go there itself. Products that watch machines, read databases or start jobs are
      // told from everywhere where those are, and many have a login that we cannot read. A stranger may know a name, such as
      // the place where the whole company logs in, but has nothing to ask there, and does not know the numbers.
      case CONNECT_PRIVATE -> letIn ? Action.RECORD : request == null || request.from() != Request.From.FAR ? Action.ALLOW
          : operation instanceof Connect to && (to.isByName() ? !isStranger || !to.isWritten(part) : !isStranger && !to.isWritten(part)) ? Action.RECORD : Action.BLOCK;
      // A program that asks itself for a page has no login to get past.
      case MISLEAD_CHECK -> isHere ? Action.ALLOW : Action.BLOCK;
      // Who writes a page for a web site looks at it before others do. He sees what he typed himself. Whoever follows a link of
      // somebody else sees what that one wrote, and then it does not matter whether the program let him in.
      case PAGE_GRAMMAR -> request != null && request.cause() == Request.Cause.THIS_SITE ? Action.RECORD : Action.BLOCK;
      // Many products have a console for statements and a login of their own that we cannot read. Some servers are asked in
      // a programming language, as others are in SQL, and some are there to run the programs that people send them. What a
      // script then does is judged by itself.
      case QUERY_GRAMMAR, WRITE_CODE, RUN_SCRIPT, DEPLOY -> {
        boolean isQuestion = choice == Choice.QUERY_GRAMMAR || operation instanceof Load
            || operation instanceof Evaluate code && code.language().isScript();
        // Products keep the templates that people write, and fill them in later for others. What one may do then is judged by itself.
        boolean isTemplate = operation instanceof Evaluate code && code.language().use == Language.Use.TEXT;
        if (isTemplate && request != null && request.isAnswered() && !isStranger) yield Action.RECORD;
        // One part of a product may finish what the other began. And a product may ask people for a piece, and know where it belongs.
        boolean isPlaced = operation instanceof Query query ? query.isPattern(part) : operation instanceof Evaluate code && code.isPlaced(part);
        if (!operation.isAll(text, part)) yield isPeer && isHere || letIn && isPlaced ? Action.RECORD : Action.BLOCK;
        // Whoever speaks the protocol of a database does nothing else, and one part of a server sends the others what they run.
        if (isPeer && (choice == Choice.QUERY_GRAMMAR || operation instanceof Load)) yield Action.ALLOW;
        // The members of a cluster hand each other their work.
        yield letIn || isPeer && request != null && request.from() != Request.From.FAR || isQuestion && !isStranger ? Action.RECORD : Action.BLOCK;
      }
      // A product for web sites lets people edit its pages, and knows how their names end.
      case WRITE_RUNNABLE -> letIn && part.author() == Author.OUTSIDE && isInCode() ? Action.RECORD : Action.BLOCK;
      case READ_ELSEWHERE, WRITE_ELSEWHERE -> {
        // Nobody has to climb out of the directory that the program chose, or needs what belongs to the operating system.
        boolean isUrl = operation instanceof Connect;
        if (!isUrl && !(operation instanceof UseFile) || Places.climbs(text) || (operation instanceof UseFile file ? file.isPrivate() : Places.isPrivate(text))) yield Action.BLOCK;
        // A configuration file may name a class that writes a file, and a program cleans up through all kinds of helpers. It
        // may also hold an expression such as payload.delete(), and we see that nobody sent the text of it.
        if (part.author() == Author.CONTENT) {
          if (seen.content() == null) yield Action.ALLOW;
          yield !seen.content().isConfigured() ? Action.BLOCK : request == null ? Action.ALLOW : Action.RECORD;
        }
        // What somebody sent did not name a file for the program to use. It is a program that chose to use one.
        boolean isChosen = part.known() == null && seen.content() != null && seen.content().text() != null;
        if (part.from() > 0 || isChosen && !letIn) yield Action.BLOCK;
        // Who was let in may look after the files of the machine and says from the root on where they are.
        if (operation instanceof UseFile file && file.isCodeInPlace()) yield letIn ? Action.RECORD : Action.BLOCK;
        // So do members of a cluster. Of the others we may only have missed that the program let them in, but a program that asks
        // people for the address of a page does not expect the one of a file.
        yield letIn || isHere || isPeer ? Action.ALLOW : isStranger || isUrl ? Action.BLOCK : Action.RECORD;
      }
      case READ_PRIVATE -> isSetting || letIn && operation instanceof UseFile file && file.kept() == UseFile.Kept.FOR_ITSELF ? Action.RECORD : Action.BLOCK;
      // Whoever runs the program looks into it from his own network, and may have a login that we cannot read.
      case READ_MEMORY -> letIn ? Action.ALLOW : isPeer || request.from() != Request.From.FAR ? Action.RECORD : Action.BLOCK;
      case START_PROGRAM, LOAD_CODE -> isSetting ? Action.RECORD : Action.BLOCK;
      default -> Action.BLOCK;
    };
  }

  /**
   * Whether no code names the platform method that is about to run. Code that calls a method holds the method's name.
   * Code that was told by data which method to call does not. When the nearest code is of that kind, the name came out
   * of an expression, a script or an object stream. This needs no list of engines, and it holds for one that nobody
   * has heard of.
   */
  public static boolean nobodyNames(Observation seen) {
    Frame reached = null; // the platform's method that the next frame called
    boolean handed = false; // through something that calls what it is handed
    boolean unnamed = false; // and the code that handed it over does not hold its name
    for (Frame frame : seen.stack()) {
      if (reached != null && Platform.callsWhatItIsHanded(frame)) {
        handed = true;
        continue;
      }
      if (Platform.isProxy(frame)) continue;
      if (frame.kind() == Frame.Kind.GENERATED) return true;
      boolean platform = frame.kind() == Frame.Kind.PLATFORM;
      boolean itsOwnAffair = platform && !unnamed && !Platform.runsData(frame);
      if (reached != null && handed && !itsOwnAffair && !seen.holdsNameOf(reached, frame)) unnamed = true;
      else if (unnamed || !platform) return false;
      else {
        reached = frame;
        handed = false;
      }
    }
    return unnamed;
  }
}

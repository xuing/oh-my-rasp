package io.ohmyrasp.agent.core;

import java.util.List;
import java.util.Set;
import java.util.function.BiFunction;

/**
 * The detection algorithm. Every operation is cut into parts by who wrote them; each part decided something;
 * {@link Choice} says whether that author may decide it.
 */
public final class Judge {
  private Judge() {}

  public static Verdict judge(Observation seen) {
    if (seen.operation().isHarmless(seen.request())) return Verdict.NOTHING;
    // Somebody is being served whom the program did not let in, and what is about to happen matters. Then a person should look
    // at it also when nobody that we know wrote it. A name out of a database looks like that, and so does what a client sent
    // in a form that we cannot read.
    boolean asksWho = seen.request() instanceof Request request && request.caller() != Request.Caller.LET_IN && !request.isFromPart() && seen.operation().isGrave();
    // The strings in the program's code are expensive to collect. They can only take decisions away from the others,
    // so they are not needed when nobody else decided anything.
    Verdict verdict = look(seen, asksWho, (text, i) -> Part.split(text, i, seen, false));
    if (verdict.action() != Action.ALLOW) verdict = look(seen, asksWho, (text, i) -> Part.split(text, i, seen, true));
    // The longest text explains a part best, so a client could hide what it decided behind a longer text that decides nothing,
    // or that it may say. Nothing that it adds may make it look better. So each value has a say of its own, too.
    if (verdict.action() != Action.BLOCK && seen.request() != null) {
      Verdict each = look(seen, false, (text, i) -> Part.each(text, i, seen));
      if (each.action().compareTo(verdict.action()) > 0) verdict = each;
    }
    if (verdict.action() == Action.BLOCK) return verdict;

    // Nobody's text was found. The operation itself may still have been chosen by data.
    Choice whole = seen.operation().whole();
    if (whole != null && whole.when(Author.CONTENT) == Action.BLOCK && nobodyNames(seen)) {
      String text = String.join(" ", seen.operation().texts());
      Author author = seen.content() instanceof Content content ? content.author() : Author.CONTENT;
      verdict = stronger(verdict, whole, new Part(author, 0, text.length(), null, null), text, seen);
      if (verdict.action() == Action.BLOCK) return verdict;
    }
    if (seen.operation().isKnownAttack()) {
      String text = String.join(" ", seen.operation().texts());
      return new Verdict(Action.BLOCK, Choice.KNOWN_ATTACK, Author.UNKNOWN, text, 0, text.length(), null);
    }
    return verdict;
  }

  /**
   * What the client that sent {@code request} decides in {@code operation}. When a server hands its work from thread to
   * thread, what was sent is all that tells whose work it is.
   */
  public static Verdict asked(Request request, Operation operation) {
    var seen = new Observation.Known(operation, List.of(), Set.of(), request, null, List.of(), List.of());
    return look(seen, false, (text, i) -> Part.split(text, i, seen, false));
  }

  /** Whether the program's own code holds what makes the file run: its suffix, or the whole path. */
  private static boolean isInCode(Observation seen) {
    List<String> texts = seen.operation().texts();
    int telling = seen.operation() instanceof UseFile file && file.isPage() ? 1 : 0;
    for (String literal : seen.literals()) if (literal.endsWith(texts.get(telling)) && seen.operation().mayComeFrom(telling, literal)) return true;
    return false;
  }

  /**
   * @param asksWho whether to report what nobody can explain
   * @param parts the parts of each text, by its number
   */
  private static Verdict look(Observation seen, boolean asksWho, BiFunction<String, Integer, List<Part>> parts) {
    Verdict strongest = Verdict.NOTHING;
    Operation operation = seen.operation();
    List<String> texts = operation.texts();
    for (int i = 0; i < texts.size(); i++) {
      String text = texts.get(i);
      Verdict here = Verdict.NOTHING;
      for (Part part : parts.apply(text, i)) {
        // The program may decide everything.
        if (part.author() == Author.PROGRAM || part.author() == Author.UNKNOWN && !asksWho) continue;
        Choice choice = operation.decidedBy(i, part);
        if (choice != null) here = stronger(here, choice, part, text, seen);
      }
      // The first text says what is done, as the path of a file does. What else is known of it says less.
      if (strongest.choice() == null || here.weighs(strongest) > 0) strongest = here;
    }
    return strongest;
  }

  private static Verdict stronger(Verdict before, Choice choice, Part part, String text, Observation seen) {
    Action action = choice.when(part.author());
    if (part.author() == Author.UNKNOWN) {
      // A program does not write itself a way out of its directory.
      if (Places.climbs(text.substring(part.from(), part.to()))) action = Action.RECORD;
      // Only behind very much else can a client hide what it wrote. So that much makes it answer for what nobody can explain.
      if ((action != Action.ALLOW || choice == Choice.RUN_SCRIPT) && seen.request().isCut()) action = Action.BLOCK;
    }
    if (action == Action.ALLOW) return before;
    if (action == Action.BLOCK) action = asUsual(choice, part, text, seen);
    // What somebody else decided is kept, also when he may. Of two parts that weigh the same, the longer one says more: in
    // files/../../etc/passwd the first slash is in the request too.
    var verdict = new Verdict(action, choice, part.author(), text, part.from(), part.to(), part.place());
    int weighs = verdict.weighs(before);
    if (weighs == 0) weighs = part.to() - part.from() - (before.to() - before.from());
    return before.choice() != null && weighs <= 0 ? before : verdict;
  }

  /** What is an attack when a stranger does it, and the ordinary use of a product when others do. */
  private static Action asUsual(Choice choice, Part part, String text, Observation seen) {
    Request request = seen.request();
    // Who handed in the script that is at work, or else who is being served. Without either, nobody from outside is there.
    Request.Caller caller = seen.content() instanceof Content content && content.by() != null ? content.by()
        : request == null ? Request.Caller.LET_IN : request.caller();
    boolean letIn = caller == Request.Caller.LET_IN;
    boolean isHere = request != null && request.from() == Request.From.HERE;
    // Running code is what a script engine is for. A product that runs its own scripts, or offers an engine to the
    // people it let in, does what it was built to do. A stranger's request has no business there.
    if (seen.content() instanceof Content content && content.kind() == Content.Kind.SCRIPT) {
      if (part.author() == Author.CONTENT) return request == null ? Action.ALLOW : Action.RECORD;
      if (letIn && content.outside()) return Action.RECORD;
    }
    // What people whom the program let in have sent before is how they set it up.
    boolean isSetting = letIn && part.author() == Author.OUTSIDE && request != null && request.isAnswered();
    return switch (choice) {
      // Members of a cluster tell each other where they are. When all run on one machine, that is where they are. Products
      // are told the names of their mail server and their database, and many of those run on the same machine too. The
      // program says there what it says to every server, unless it was told that as well.
      case CONNECT_INSIDE -> isHere && !Address.choosesProtocol(text, part) ? Action.ALLOW
          : isSetting || seen.operation() instanceof Connect connect
              && (caller != Request.Caller.STRANGER && !connect.isAsked(part) || connect.isOpenTo(request, part)) ? Action.RECORD : Action.BLOCK;
      // A client in the same network could go there itself. One from outside does not know the numbers there. It may know a
      // name, such as the place where the whole company logs in, but a stranger has nothing to ask at it.
      case CONNECT_PRIVATE -> letIn ? Action.RECORD : request == null || request.from() != Request.From.FAR ? Action.ALLOW
          : seen.operation() instanceof Connect connect && connect.isByName()
              && (caller != Request.Caller.STRANGER || !connect.isAsked(part)) ? Action.RECORD : Action.BLOCK;
      // A program that asks itself for a page has no login to get past.
      case MISLEAD_CHECK -> isHere ? Action.ALLOW : Action.BLOCK;
      // Who writes a page for a web site looks at it before others do. He sees what he typed himself. Whoever follows a link of
      // somebody else sees what that one wrote, and then it does not matter whether the program let him in.
      case PAGE_GRAMMAR -> request != null && request.cause() == Request.Cause.THIS_SITE ? Action.RECORD : Action.BLOCK;
      // Many products have a console for statements and a login of their own that we cannot read. Some servers are asked in
      // a programming language, as others are in SQL, and some are there to run the programs that people send them. What a
      // script then does is judged by itself.
      case QUERY_GRAMMAR, WRITE_CODE, RUN_SCRIPT, DEPLOY -> {
        boolean isQuestion = choice == Choice.QUERY_GRAMMAR || seen.operation() instanceof Load
            || seen.operation() instanceof Evaluate code && code.language() == Language.SCRIPT;
        boolean isPeer = caller == Request.Caller.PEER;
        // One part of a product may finish what the other began. A script may be whole and still stand below lines of the program.
        if (choice != Choice.RUN_SCRIPT && !seen.operation().isAll(text, part)) yield request != null && request.isFromPart() ? Action.RECORD : Action.BLOCK;
        // Whoever speaks the protocol of a database does nothing else.
        if (isQuestion && isPeer) yield Action.ALLOW;
        // The members of a cluster hand each other their work.
        boolean isWork = isPeer && request != null && request.from() != Request.From.FAR;
        yield letIn || isWork || isQuestion && caller != Request.Caller.STRANGER ? Action.RECORD : Action.BLOCK;
      }
      // A product for web sites lets people edit its pages, and knows how their names end.
      case WRITE_RUNNABLE -> letIn && part.author() == Author.OUTSIDE && isInCode(seen) ? Action.RECORD : Action.BLOCK;
      case READ_ELSEWHERE, WRITE_ELSEWHERE -> {
        // Nobody has to climb out of the directory that the program chose, or needs what belongs to the operating system.
        boolean isUrl = seen.operation() instanceof Connect;
        if (!isUrl && !(seen.operation() instanceof UseFile) || Places.isPrivate(text) || Places.climbs(text)) yield Action.BLOCK;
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
        if (seen.operation() instanceof UseFile file && file.isCodeInPlace()) yield letIn ? Action.RECORD : Action.BLOCK;
        // So do members of a cluster. Of the others we may only have missed that the program let them in, but a program that asks
        // people for the address of a page does not expect the one of a file.
        yield letIn || isHere || caller == Request.Caller.PEER ? Action.ALLOW : caller == Request.Caller.STRANGER || isUrl ? Action.BLOCK : Action.RECORD;
      }
      case READ_PRIVATE -> isSetting || letIn && seen.operation() instanceof UseFile file && file.kept() == UseFile.Kept.FOR_ITSELF ? Action.RECORD : Action.BLOCK;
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

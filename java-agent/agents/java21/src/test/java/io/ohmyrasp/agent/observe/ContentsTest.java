package io.ohmyrasp.agent.observe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import example.Engine;
import groovy.lang.Script;
import io.ohmyrasp.agent.core.Content;
import io.ohmyrasp.agent.core.Request;
import io.ohmyrasp.agent.core.Written;
import java.util.List;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;

public class ContentsTest {
  private static final String TEXT = "['id'].execute()";

  /** What a script calls to be looked at. */
  public static Object look() {
    return Contents.on(CallStack.walk(), null);
  }

  private static Sent request(Request.Caller caller, String body) {
    return new Sent() {
      @Override
      Written read() {
        var written = new Written();
        written.add("body", body);
        return written;
      }

      @Override
      public Caller caller() {
        return caller;
      }

      @Override
      public From from() {
        return From.FAR;
      }

      @Override
      public Cause cause() {
        return Cause.NOT_KNOWN;
      }
    };
  }

  /** The loader that an engine makes for one script, with a class whose {@code run} calls {@link #look}. */
  private static final class ScriptLoader extends ClassLoader {
    ScriptLoader() {
      super(ContentsTest.class.getClassLoader());
    }

    Class<?> make(String name, String extended) {
      var writer = new ClassWriter(0);
      writer.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, name, null, extended, null);
      var constructor = writer.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
      constructor.visitCode();
      constructor.visitVarInsn(Opcodes.ALOAD, 0);
      constructor.visitMethodInsn(Opcodes.INVOKESPECIAL, extended, "<init>", "()V", false);
      constructor.visitInsn(Opcodes.RETURN);
      constructor.visitMaxs(1, 1);
      var run = writer.visitMethod(Opcodes.ACC_PUBLIC, "run", "()Ljava/lang/Object;", null, null);
      run.visitCode();
      run.visitMethodInsn(Opcodes.INVOKESTATIC, "io/ohmyrasp/agent/observe/ContentsTest", "look", "()Ljava/lang/Object;", false);
      run.visitInsn(Opcodes.ARETURN);
      run.visitMaxs(1, 1);
      byte[] file = writer.toByteArray();
      Contents.defined(this, file); // as the platform tells us
      return defineClass(name, file, 0, file.length);
    }
  }

  private static Content run(Class<?> script) {
    try {
      Object made = script.getConstructor().newInstance();
      return (Content) script.getMethod("run").invoke(made);
    } catch (ReflectiveOperationException broken) {
      throw new AssertionError(broken);
    }
  }

  private static Class<?> compiled(Sent request) {
    return Engine.compile(() -> {
      Contents.given(Content.Kind.SCRIPT, TEXT).begin(request);
      return new ScriptLoader().make("Script1", "groovy/lang/Script");
    });
  }

  @Test
  void aScriptFromOutsideIsKnownWhenItRunsLater() {
    Content content = run(compiled(request(Request.Caller.STRANGER, "source=" + TEXT)));
    assertEquals(new Content(Content.Kind.SCRIPT, TEXT, true, Request.Caller.STRANGER), content);
  }

  @Test
  void aScriptOfTheProgramStaysOne() {
    assertFalse(run(compiled(null)).outside());
    assertFalse(run(compiled(request(Request.Caller.STRANGER, "id=1"))).outside());
  }

  @Test
  void whatIsMadeMeanwhileForTheProgramIsNoScript() {
    var request = request(Request.Caller.STRANGER, "source=" + TEXT);
    // The script is at work, and the program makes a class for itself, in a loader of its own.
    Class<?> helper = Engine.evaluate(() -> {
      Contents.given(Content.Kind.SCRIPT, TEXT).begin(request);
      return new ScriptLoader().make("Helper", "java/lang/Object");
    });
    assertNull(run(helper));
    // The program's own script, which an outside script made it compile.
    Class<?> own = Engine.evaluate(() -> {
      Contents.given(Content.Kind.SCRIPT, TEXT).begin(request);
      return Engine.compile(() -> {
        Contents.given(Content.Kind.SCRIPT, "report.title").begin(request);
        return new ScriptLoader().make("Report", "groovy/lang/Script");
      });
    });
    assertFalse(run(own).outside());
  }

  @Test
  void theContentIsWhatTheInnermostInterpreterWorksOn() {
    var request = request(Request.Caller.NOT_KNOWN, "source=" + TEXT);
    Supplier<Object> look = () -> {
      Contents.given(Content.Kind.SCRIPT, TEXT).begin(request);
      return look();
    };
    var content = (Content) Engine.evaluate(look);
    assertTrue(content.outside());
    assertEquals(Request.Caller.NOT_KNOWN, content.by());
    // It is over when the interpreter is gone from the stack.
    assertNull(look());
  }

  @Test
  void aTextThatOneEngineHandsToAnotherIsReportedOnce() {
    boolean[] handedOn = new boolean[3];
    for (int round = 0; round < 2; round++) {
      int at = round;
      Engine.evaluate(() -> {
        handedOn[at] = Contents.given(Content.Kind.SCRIPT, TEXT) == null;
        Contents.given(Content.Kind.SCRIPT, TEXT).begin(null);
        if (at == 0) handedOn[2] = Engine.compile(() -> Contents.given(Content.Kind.SCRIPT, TEXT) == null);
        return null;
      });
    }
    assertFalse(handedOn[0]);
    assertFalse(handedOn[1], "the same script again is another one");
    assertTrue(handedOn[2]);
    assertNotNull(Script.class);
  }
}

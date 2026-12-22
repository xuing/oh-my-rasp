package io.ohmyrasp.agent.hook;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

final class MavenSourceTest {
  private static StackTraceElement call(String type, String method) {
    return new StackTraceElement(type, method, null, -1);
  }

  @Test
  void requiresTheCompilerPluginToBeTheDirectCaller() {
    StackTraceElement[] frames = {
        call("com.sun.tools.javac.api.JavacTool", "getTask"),
        call("com.sun.tools.javac.api.JavacTool", "getTask"),
        call("org.codehaus.plexus.compiler.javac.JavaxToolsCompiler", "compileInProcess"),
        call("org.codehaus.plexus.compiler.javac.JavacCompiler", "performCompile"),
        call("org.apache.maven.plugin.compiler.AbstractCompilerMojo", "execute"),
        call("org.apache.maven.plugin.compiler.CompilerMojo", "execute"),
        call("org.apache.maven.plugin.DefaultBuildPluginManager", "executeMojo")
    };
    assertTrue(JavacSourceReads.mavenCompiler(frames));
    frames[5] = call("org.apache.maven.plugin.compiler.TestCompilerMojo", "execute");
    assertTrue(JavacSourceReads.mavenCompiler(frames));
    frames[1] = call("example.CustomProcessor", "compile");
    assertFalse(JavacSourceReads.mavenCompiler(frames));
    assertFalse(JavacSourceReads.mavenCompiler(new StackTraceElement[0]));
  }

  @Test
  void anApplicationFileObjectCannotAssertItsOwnOrigin() {
    assertFalse(JavacSourceReads.mavenSource(new Object() {
      public String getName() { throw new AssertionError("application callback"); }
    }));
    assertTrue(JavacSourceReads.projectSource("/work/src/main/java/example/Report.java"));
    assertTrue(JavacSourceReads.projectSource("/work/src/test/java/example/ReportTest.java"));
    assertFalse(JavacSourceReads.projectSource("src/main/java/example/Report.java"));
    assertFalse(JavacSourceReads.projectSource("/work/src/main/java/../Report.java"));
    assertFalse(JavacSourceReads.projectSource("/work/uploads/Report.java"));
    assertFalse(JavacSourceReads.projectSource("/work/src/main/java/data.txt"));
  }
}

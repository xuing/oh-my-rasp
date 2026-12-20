package io.ohmyrasp.agent.file;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.hook.HookActivation;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.StandardLocation;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

final class JavacClassOutputTest {
  private static final String NAME = "org.example.webapp.Example";
  private static final String RELATIVE = "org/example/webapp/Example.class";
  @TempDir Path temp;

  @BeforeEach void activate() {
    HookActivation.activate();
  }

  @AfterEach void reset() {
    HookActivation.deactivate();
    HookActivation.activate();
  }

  @Test void realDirectoryFileMustBelongToTheCurrentOutputLocation() throws Exception {
    Path output = Files.createDirectories(temp.resolve("target/test-classes"));
    Files.createDirectories(output.resolve(RELATIVE).getParent());
    try (StandardJavaFileManager manager =
             ToolProvider.getSystemJavaCompiler().getStandardFileManager(null, null, null)) {
      manager.setLocation(StandardLocation.CLASS_OUTPUT, Collections.singletonList(output.toFile()));
      JavaFileObject file = manager.getJavaFileForOutput(
          StandardLocation.CLASS_OUTPUT, NAME, JavaFileObject.Kind.CLASS, null);
      Path actual = (Path) StandardJavaFileManager.class.getMethod("asPath", javax.tools.FileObject.class)
          .invoke(manager, file);
      Object token = JavacClassOutput.enter(file, manager);
      try {
        JavacClassOutput scope = (JavacClassOutput) token;
        assertTrue(scope.output(actual));
        Object unknown = JavacClassOutput.enter(file, new Object());
        try {
          assertFalse(((JavacClassOutput) unknown).output(actual));
        } finally {
          JavacClassOutput.exit(unknown);
        }
        assertFalse(scope.output(output.resolve(RELATIVE)), "another Path with equal spelling");
        assertFalse(JavacClassOutput.matches(actual), "not called by ClassWriter");
        assertEquals("deployment_artifact", ScriptFileWrite.protectedWriteBasis(actual.toString()));
        Path other = Files.createDirectories(temp.resolve("other/target/classes"));
        manager.setLocation(StandardLocation.CLASS_OUTPUT, Collections.singletonList(other.toFile()));
        assertFalse(scope.output(actual));
      } finally {
        JavacClassOutput.exit(token);
      }
    }
  }

  @Test void outputIsNotAPathGrant() throws Exception {
    Path output = Files.createDirectories(temp.resolve("target/classes"));
    Path file = output.resolve(RELATIVE);
    Files.createDirectories(file.getParent());
    assertTrue(JavacClassOutput.exactOutput(output, NAME, file));
    assertFalse(JavacClassOutput.matches(file));
    assertTrue(ScriptFileWrite.protectedWrite(file.toString()));
    assertFalse(JavacClassOutput.exactOutput(output, NAME + "Other", file));
    assertFalse(JavacClassOutput.exactOutput(output, NAME, temp.resolve(RELATIVE)));
    assertFalse(JavacClassOutput.exactOutput(output, "org..example.webapp.Example", file));
    assertFalse(JavacClassOutput.exactOutput(output, NAME, file.resolveSibling("Example.jar")));
    for (String parent : new String[]{"webapps/site", "webapps/site/target/classes",
        "public/target/test-classes", "webapp/target/classes", "server/WEB-INF/target/classes", "other"}) {
      Path root = temp.resolve(parent);
      Path target = root.resolve(RELATIVE);
      Files.createDirectories(target.getParent());
      assertFalse(JavacClassOutput.exactOutput(root, NAME, target), parent);
    }
  }

  @Test void linksCannotRedirectAnOtherwiseMatchingTarget() throws Exception {
    Path output = Files.createDirectories(temp.resolve("target/classes"));
    Path target = output.resolve(RELATIVE);
    Files.createDirectories(target.getParent());
    Path other = Files.createFile(temp.resolve("other.class"));
    Files.createSymbolicLink(target, other);
    assertFalse(JavacClassOutput.exactOutput(output, NAME, target));
    Files.delete(target);
    Files.createLink(target, other);
    assertFalse(JavacClassOutput.exactOutput(output, NAME, target));
    Files.delete(target);
    Files.delete(target.getParent());
    Files.createSymbolicLink(target.getParent(), temp);
    assertFalse(JavacClassOutput.exactOutput(output, NAME, target));
  }

  @Test void theRealOutputMethodHasBalancedObservationIncludingExceptionalExit() throws Exception {
    String owner = "com/sun/tools/javac/file/PathFileObject";
    assertTrue(ContainerDeploymentVisitor.matches(owner));
    List<String> calls = new ArrayList<>();
    try (InputStream in = ClassLoader.getSystemResourceAsStream(owner + ".class")) {
      ClassReader reader = new ClassReader(in);
      ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
      reader.accept(new ClassVisitor(Opcodes.ASM9, writer) {
        @Override public MethodVisitor visitMethod(int a, String n, String d, String s, String[] e) {
          return ContainerDeploymentVisitor.wrap(owner, super.visitMethod(a, n, d, s, e), a, n, d);
        }
      }, ClassReader.EXPAND_FRAMES);
      new ClassReader(writer.toByteArray()).accept(new ClassVisitor(Opcodes.ASM9) {
        @Override public MethodVisitor visitMethod(int a, String n, String d, String s, String[] e) {
          return new MethodVisitor(Opcodes.ASM9) {
            @Override public void visitMethodInsn(int op, String type, String method, String desc, boolean itf) {
              if (type.endsWith("/JavacClassOutput")) calls.add(n + ":" + method);
            }
          };
        }
      }, 0);
    }
    assertEquals(1, Collections.frequency(calls, "openOutputStream:enter"));
    assertEquals(2, Collections.frequency(calls, "openOutputStream:exit"));
    assertEquals(3, calls.size());
    HookActivation.deactivate();
    assertNull(JavacClassOutput.enter(null, null));
    JavacClassOutput.exit(null);
  }
}

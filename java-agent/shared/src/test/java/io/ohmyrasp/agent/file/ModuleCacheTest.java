package io.ohmyrasp.agent.file;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertEquals;

import io.ohmyrasp.agent.hook.HookActivation;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.zip.ZipEntry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

final class ModuleCacheTest {
  private static final String MEMBER = "org/example/extension/html/Report.class";

  @Test void onlyAnHtmlPackageInsideAClassMemberQualifies() {
    assertTrue(ModuleCache.classMember(MEMBER));
    assertTrue(ModuleCache.classMember("org/example/html/A$B.class"));
    for (String other : new String[] {null, "", "/org/html/A.class", "html/A.class", "org/html/../A.class",
        "org/./html/A.class", "org/html/A.jsp", "org/html/A.class ", "org/html/%20.class", "org/webapps/html/A.class",
        "org/HTML/A.class", "org/html/Root/A.class", "org/html/A.txt.class", "org/html/html/A.class",
        "org/html/3Invalid.class", "org/html/sub\\file.class", "org//html/A.class"}) {
      assertFalse(ModuleCache.classMember(other), other);
    }
  }

  @Test void theExactNewFileAndItsParentMustBeLocal(@TempDir Path directory) throws Exception {
    Path temp = directory.toRealPath();
    Path dest = temp.resolve("instance/.lib-cache/library/" + MEMBER);
    Files.createDirectories(dest.getParent());
    assertTrue(ModuleCache.destination(temp, dest.toString(), MEMBER));
    assertFalse(ModuleCache.destination(temp, dest.toString(), "org/example/extension/html/Other.class"));
    assertFalse(ModuleCache.destination(temp.resolve("unrelated"), dest.toString(), MEMBER));
    assertFalse(ModuleCache.destination(temp, dest.toString().replace("/instance/", "/instance/./"), MEMBER));
    Files.createFile(dest);
    assertFalse(ModuleCache.destination(temp, dest.toString(), MEMBER));
    Files.delete(dest);
    Files.createSymbolicLink(dest, temp.resolve("missing"));
    assertFalse(ModuleCache.destination(temp, dest.toString(), MEMBER));
    Path alias = Files.createSymbolicLink(temp.resolve("alias"), temp.resolve("instance"));
    assertFalse(ModuleCache.destination(temp, alias.resolve(".lib-cache/library/" + MEMBER).toString(), MEMBER));
  }

  @Test void deploymentAndUnknownDestinationsAreNotCaches(@TempDir Path directory) throws Exception {
    Path temp = directory.toRealPath();
    for (String root : new String[] {"webapps/demo/.lib-cache/lib", "WEB-INF/.cache/lib",
        "static/.cache/lib", "ROOT/.cache/lib", "library", "instance/.cache", "instance/.cache/.cache/module"}) {
      Path dest = temp.resolve(root).resolve(MEMBER);
      Files.createDirectories(dest.getParent());
      assertFalse(ModuleCache.destination(temp, dest.toString(), MEMBER), root);
    }
  }

  @Test void aTemporaryArchiveMustBeBesideTheExactPackageTree(@TempDir Path directory) {
    Path cache = directory.resolve("instance/.lib-cache/reports");
    String path = cache.resolve(MEMBER).toString();
    assertTrue(ModuleCache.besideMember(cache.resolve("reports.jar"), path, MEMBER));
    for (Path archive : new Path[] {directory.resolve("reports.jar"), cache.resolve("other/reports.jar"),
        cache.resolve("../reports/reports.jar"), cache.resolve("reports.zip")}) {
      assertFalse(ModuleCache.besideMember(archive, path, MEMBER), archive.toString());
    }
    assertFalse(ModuleCache.besideMember(cache.resolve("reports.jar"), path, "html/Report.class"));
  }

  @Test void aCallerProvidedEntryIsNeverQueried(@TempDir Path temp) throws Exception {
    boolean active = HookActivation.active();
    Path archive = temp.resolve("reports.jar");
    try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(archive))) {
      out.putNextEntry(new ZipEntry(MEMBER));
      out.closeEntry();
    }
    try (JarFile jar = new JarFile(archive.toFile())) {
      HookActivation.activate();
      final int[] calls = new int[1];
      ZipEntry guarded = new ZipEntry(MEMBER) {
        @Override public String getName() { calls[0]++; return MEMBER; }
      };
      ModuleCache.opened(new Object(), jar, guarded);
      assertEquals(0, calls[0]);
      assertTrue(ModuleCache.take() == null);
    } finally {
      if (!active) HookActivation.deactivate();
    }
  }

  @Test void onlyTheConstructorOpeningTheFileChecksThePath() throws Exception {
    for (final boolean backport : new boolean[] {true, false}) {
      final int[] calls = new int[1];
      new ClassReader("java.io.FileOutputStream").accept(new ClassVisitor(Opcodes.ASM9) {
        @Override public MethodVisitor visitMethod(int access, String name, final String desc,
            String signature, String[] exceptions) {
          if (!name.equals("<init>")) return null;
          MethodVisitor sink = new MethodVisitor(Opcodes.ASM9) {
            @Override public void visitMethodInsn(int op, String owner, String method, String descriptor, boolean itf) {
              if ("fixture/Hooks".equals(owner)) {
                assertEquals("(Ljava/io/File;Z)V", desc);
                assertEquals(backport ? "beforeFileWrite" : "beforeFileWriteObject", method);
                calls[0]++;
              }
            }
          };
          return StreamReadVisitor.outputConstructor(sink, access, desc, "fixture/Hooks", backport);
        }
      }, ClassReader.EXPAND_FRAMES);
      assertEquals(1, calls[0]);
    }
  }
}

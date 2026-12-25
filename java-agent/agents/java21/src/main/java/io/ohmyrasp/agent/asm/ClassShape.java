package io.ohmyrasp.agent.asm;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.MethodVisitor;

/**
 * What a class declares, read from its file without the code. Most classes of a program have nothing to tell, and this
 * is enough to see that.
 */
final class ClassShape {
  private final String name;
  private final String parent;
  private final Set<String> interfaces;
  private final Set<String> members = new HashSet<>();

  ClassShape(ClassReader file) {
    name = file.getClassName();
    parent = file.getSuperName();
    interfaces = new HashSet<>(Arrays.asList(file.getInterfaces()));
    file.accept(new ClassVisitor(OhMyRaspTransformer.api()) {
      @Override
      public FieldVisitor visitField(int access, String field, String descriptor, String signature, Object value) {
        members.add(field + ' ' + descriptor);
        return null;
      }

      @Override
      public MethodVisitor visitMethod(int access, String method, String descriptor, String signature, String[] exceptions) {
        members.add(method + descriptor);
        return null;
      }
    }, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
  }

  String name() {
    return name;
  }

  /** The class that it extends, or null. */
  String parent() {
    return parent;
  }

  /** Whether the class itself says that it implements {@code type}. What its parents implement is not known here. */
  boolean isA(String type) {
    return interfaces.contains(type);
  }

  /** @param member a method such as {@code close()V}, or a field such as {@code path Ljava/lang/String;} */
  boolean declares(String member) {
    return members.contains(member);
  }

  Set<String> members() {
    return members;
  }
}

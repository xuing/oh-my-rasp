package io.ohmyrasp.agent.asm;

import java.util.List;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;

/** Which entry of an archive the program is unpacking. Its name is the word of whoever made the archive. */
final class ArchiveHookModule extends HookTable {
  private static final String NEXT = "java/util/zip/ZipInputStream.getNextEntry()Ljava/util/zip/ZipEntry;";
  private static final String OPEN = "java/util/zip/ZipFile.getInputStream(Ljava/util/zip/ZipEntry;)Ljava/io/InputStream;";

  ArchiveHookModule() {
    before(NEXT, "clearArchiveEntry()V");
    after(NEXT, "afterZipEntryRead(Ljava/lang/Object;Ljava/lang/Object;)V", RESULT, THIS);
    for (String close : List.of("ZipInputStream.closeEntry()V", "ZipInputStream.close()V", "ZipFile.close()V")) {
      before("java/util/zip/" + close, "closeArchiveReader(Ljava/lang/Object;)V", THIS);
    }
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    if (!method.toString().equals(OPEN)) return super.add(method, visitor);
    return new EntryAdvice(method, visitor) {
      private int name;

      @Override
      protected void onMethodEnter() {
        invokeHook("clearArchiveEntry()V");
        name = newLocal(Type.getType(String.class));
        visitInsn(ACONST_NULL);
        checkCast(Type.getType(String.class));
        storeLocal(name);
      }

      /** An entry is an object of the program. The name that counts is the one that the archive looks for. */
      @Override
      public void visitFieldInsn(int opcode, String owner, String field, String descriptor) {
        super.visitFieldInsn(opcode, owner, field, descriptor);
        if (opcode == GETFIELD && owner.equals("java/util/zip/ZipEntry") && field.equals("name")) {
          dup();
          storeLocal(name);
        }
      }

      @Override
      protected void onMethodExit(int opcode) {
        if (opcode != ARETURN) return;
        dup();
        loadLocal(name);
        loadThis();
        invokeHook("afterZipLookup(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/Object;)V");
      }
    };
  }
}

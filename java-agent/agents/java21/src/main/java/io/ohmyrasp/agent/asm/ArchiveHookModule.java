package io.ohmyrasp.agent.asm;

import java.util.List;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;

/** Which entry of an archive the program is unpacking. Its name is the word of whoever made the archive. */
final class ArchiveHookModule extends HookTable {
  private static final String NEXT = "java/util/zip/ZipInputStream.getNextEntry()Ljava/util/zip/ZipEntry;";
  private static final String OPEN = "java/util/zip/ZipFile.getInputStream(Ljava/util/zip/ZipEntry;)Ljava/io/InputStream;";
  private static final String DONE = "closeArchiveReader(Ljava/lang/Object;)V";
  private static final String MEMBER = "beforeMember(Ljava/lang/Object;Ljava/lang/Object;)V";

  ArchiveHookModule() {
    before(NEXT, DONE, THIS);
    after(NEXT, "afterZipEntryRead(Ljava/lang/Object;Ljava/lang/Object;)V", RESULT, THIS);
    for (String close : List.of("ZipInputStream.closeEntry()V", "ZipInputStream.close()V", "ZipFile.close()V")) {
      before("java/util/zip/" + close, DONE, THIS);
    }

    // Libraries that read archives by themselves. Each has a reader that goes on to the next member, or one that is asked
    // for a member. Most copies of them are in packages of other names.
    for (String reader : List.of("*ArchiveInputStream", "*/archivers/sevenz/SevenZFile", "*/tar/TarInputStream", "*/zip4j/io/inputstream/ZipInputStream")) {
      after(reader + ".getNext*", MEMBER, OBJECT, THIS);
      before(reader + ".close()V", DONE, THIS);
    }
    after("*/junrar/Archive.nextFileHeader", MEMBER, OBJECT, THIS);
    asked("*/junrar/Archive", "FileHeader", "extractFile", "getInputStream", "close()V");
    asked("*/archivers/zip/ZipFile", "ZipArchiveEntry", "canReadEntryData", "getInputStream", "close()V");
    asked("*/archivers/tar/TarFile", "TarArchiveEntry", "getInputStream", "close()V");
    asked("*/archivers/sevenz/SevenZFile", "SevenZArchiveEntry", "getInputStream");
    // The part of Commons Compress that unpacks opens the file to write to before it asks for what is in the member.
    after("*/compress/archivers/examples/Expander.lambda$expand$*", MEMBER, OBJECT, OBJECT);
    asked("*/tools/zip/ZipFile", "ZipEntry", "getInputStream", "close()V");
    asked("*/plexus/archiver/zip/ZipFile", "ZipEntry", "getInputStream", "close()V");
    asked("*/zip4j/tasks/AbstractExtractFileTask", "FileHeader", "extractFile");
    asked("*/zip4j/unzip/UnzipEngine", "FileHeader", "<init>");
    for (String read : List.of("newInputStream", "newByteChannel")) before("*/zipfs/ZipPath." + read, MEMBER, THIS, THIS);
  }

  /** @param methods those that are given a {@code member}, and the one that closes the archive */
  private void asked(String reader, String member, String... methods) {
    for (String method : methods) {
      if (method.equals("close()V")) before(reader + '.' + method, DONE, THIS);
      else before(reader + '.' + method, MEMBER, new Argument(member, false), THIS);
    }
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    if (!method.toString().equals(OPEN)) return super.add(method, visitor);
    return new EntryAdvice(method, visitor) {
      private int name;

      @Override
      protected void onMethodEnter() {
        loadThis();
        invokeHook(DONE);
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

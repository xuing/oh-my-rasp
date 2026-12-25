package io.ohmyrasp.agent.asm;

import java.util.List;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;

/** Where the platform opens, deletes, moves and lists files, and what is written into them. */
final class FileHookModule extends HookTable {
  private static final String READ = "beforeRead(Ljava/lang/Object;)V";
  private static final String WRITE = "beforeWrite(Ljava/lang/Object;)V";
  private static final String DELETE = "beforeDelete(Ljava/lang/Object;)V";
  private static final String LIST = "afterList(Ljava/lang/Object;Ljava/lang/Object;)V";
  private static final Field PATH = new Field("path", "Ljava/lang/String;");
  private static final String OLD_LIST = "java/io/File.list()[Ljava/lang/String;";
  private static final String NEW_LIST = "normalizedList()[Ljava/lang/String;";

  FileHookModule() {
    before("java/io/FileInputStream.open(Ljava/lang/String;)V", READ, 0);
    before("java/io/FileOutputStream.open(Ljava/lang/String;Z)V", WRITE, 0);
    before("java/io/RandomAccessFile.open(Ljava/lang/String;I)V", "beforeRandomAccess(Ljava/lang/String;I)V", 0, 1);
    String channel = "beforeChannel(ILjava/lang/Object;ZZ)V";
    before("sun/nio/fs/UnixChannelFactory.open(ILsun/nio/fs/UnixPath;Lsun/nio/fs/UnixChannelFactory$Flags;I)Ljava/io/FileDescriptor;",
        channel, 0, 1, flag(2, "read"), flag(2, "write"));
    before("sun/nio/fs/UnixChannelFactory.open(ILsun/nio/fs/UnixPath;Ljava/lang/String;Lsun/nio/fs/UnixChannelFactory$Flags;I)Ljava/io/FileDescriptor;",
        channel, 0, 1, flag(3, "read"), flag(3, "write"));
    before("sun/nio/fs/WindowsNativeDispatcher.CreateFile(Ljava/lang/String;IIJII)J", "beforeWindowsChannel(Ljava/lang/String;I)V", 0, 1);

    String copy = "(Ljava/nio/file/Path;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)Ljava/nio/file/Path;";
    // What is copied may be in an archive that the platform shows as a file system.
    String member = "beforeMember(Ljava/lang/Object;Ljava/lang/Object;)V";
    before("java/nio/file/Files.copy" + copy, member, 0, 0);
    before("java/nio/file/Files.copy" + copy, READ, 0);
    before("java/nio/file/Files.copy" + copy, WRITE, 1);
    before("java/nio/file/Files.move" + copy, member, 0, 0);
    before("java/nio/file/Files.move" + copy, DELETE, 0);
    before("java/nio/file/Files.move" + copy, WRITE, 1);
    before("java/io/File.renameTo(Ljava/io/File;)Z", DELETE, THIS);
    before("java/io/File.renameTo(Ljava/io/File;)Z", WRITE, 0);
    before("java/nio/file/Files.createLink(Ljava/nio/file/Path;Ljava/nio/file/Path;)Ljava/nio/file/Path;", WRITE, 0);
    before("java/nio/file/Files.createSymbolicLink(Ljava/nio/file/Path;Ljava/nio/file/Path;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/file/Path;", WRITE, 0);
    before("java/nio/file/Files.delete(Ljava/nio/file/Path;)V", DELETE, 0);
    before("java/nio/file/Files.deleteIfExists(Ljava/nio/file/Path;)Z", DELETE, 0);
    before("java/io/File.delete()Z", DELETE, THIS);
    before("java/io/File.deleteOnExit()V", DELETE, THIS);

    after(OLD_LIST, LIST, RESULT, THIS);
    after("java/io/File." + NEW_LIST, LIST, RESULT, THIS);
    after("java/nio/file/Files.newDirectoryStream", LIST, RESULT, 0);

    for (String type : List.of("java/io/FileOutputStream", "java/io/RandomAccessFile")) {
      before(type + ".write([B)V", "beforeContent(Ljava/lang/String;[B)V", PATH, 0);
      before(type + ".write([BII)V", "beforeContent(Ljava/lang/String;[BII)V", PATH, 0, 1, 2);
    }
    before("sun/nio/ch/FileChannelImpl.write(Ljava/nio/ByteBuffer;)I", "beforeContent(Ljava/lang/String;Ljava/nio/ByteBuffer;)V", PATH, 0);
  }

  /** What the flags with which a file is opened say about {@code use}. */
  private static Operand flag(int argument, String use) {
    return (method, code) -> {
      code.loadArg(argument);
      code.getField(Type.getObjectType("sun/nio/fs/UnixChannelFactory$Flags"), use, Type.BOOLEAN_TYPE);
    };
  }

  /** Later versions of Java have a method of its own for the names in a directory, which the old one calls. */
  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    boolean twice = method.toString().equals(OLD_LIST) && method.type().declares(NEW_LIST);
    return twice ? visitor : super.add(method, visitor);
  }
}

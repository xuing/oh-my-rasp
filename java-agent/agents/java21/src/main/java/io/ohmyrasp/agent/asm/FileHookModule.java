package io.ohmyrasp.agent.asm;

import java.util.List;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.Method;

/** Where the platform opens, deletes, moves and lists files, and what is written into them. */
final class FileHookModule extends HookTable {
  private static final String READ = "beforeRead(Ljava/lang/Object;)V";
  private static final String WRITE = "beforeWrite(Ljava/lang/Object;)V";
  private static final String DELETE = "beforeDelete(Ljava/lang/Object;)V";
  private static final String MOVE = "beforeMove(Ljava/lang/Object;Ljava/lang/Object;)V";
  private static final String DUMP = "beforeDump(Ljava/lang/String;)V";
  private static final String LIST = "afterList(Ljava/lang/Object;Ljava/lang/Object;)V";
  private static final String BUFFER = "beforeContent(Ljava/lang/String;Ljava/nio/ByteBuffer;)V";
  private static final Field PATH = new Field("path", "Ljava/lang/String;");
  private static final String OLD_LIST = "java/io/File.list()[Ljava/lang/String;";
  private static final String NEW_LIST = "normalizedList()[Ljava/lang/String;";
  private static final String ARCHIVE = "java/util/zip/ZipFile.<init>(Ljava/io/File;ILjava/nio/charset/Charset;)V";
  private static final String OLD_ARCHIVE = "open(Ljava/lang/String;IJZ)J";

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
    before("java/io/File.createNewFile()Z", WRITE, THIS);
    before(ARCHIVE, READ, 0);
    before("sun/management/HotSpotDiagnostic.dumpHeap(Ljava/lang/String;Z)V", DUMP, 0);
    before("com/sun/management/internal/HotSpotDiagnostic.dumpHeap(Ljava/lang/String;Z)V", DUMP, 0);

    String copy = "(Ljava/nio/file/Path;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)Ljava/nio/file/Path;";
    // What is copied may be in an archive that the platform shows as a file system.
    String member = "beforeMember(Ljava/lang/Object;Ljava/lang/Object;)V";
    before("java/nio/file/Files.copy" + copy, member, 0, 0);
    before("java/nio/file/Files.move" + copy, member, 0, 0);
    // Files has this done by the file system, and a program can ask that by itself.
    for (String system : List.of("sun/nio/fs/UnixFileSystemProvider", "sun/nio/fs/WindowsFileSystemProvider")) {
      before(system + ".copy", READ, 0);
      before(system + ".copy", WRITE, 1);
      before(system + ".copy", MOVE, 0, 1);
      before(system + ".move", DELETE, 0);
      before(system + ".move", WRITE, 1);
      before(system + ".move", MOVE, 0, 1);
      // Whoever reads the link reads what it leads to.
      for (String link : List.of(".createLink", ".createSymbolicLink")) {
        before(system + link, READ, 1);
        before(system + link, WRITE, 0);
      }
      after(system + ".newDirectoryStream", LIST, RESULT, 0);
    }
    before("sun/nio/fs/AbstractFileSystemProvider.delete", DELETE, 0);
    before("sun/nio/fs/AbstractFileSystemProvider.deleteIfExists", DELETE, 0);
    // An open directory does it with the names that are in it.
    String directory = "sun/nio/fs/UnixSecureDirectoryStream";
    String move = ".move(Ljava/nio/file/Path;Ljava/nio/file/SecureDirectoryStream;Ljava/nio/file/Path;)V";
    before(directory + move, DELETE, in(THIS, 0));
    Operand target = in((method, code) -> code.loadArg(1), 2);
    before(directory + move, WRITE, target);
    before(directory + move, MOVE, in(THIS, 0), target);
    before(directory + ".deleteFile(Ljava/nio/file/Path;)V", DELETE, in(THIS, 0));
    before(directory + ".deleteDirectory(Ljava/nio/file/Path;)V", DELETE, in(THIS, 0));
    after(directory + ".newDirectoryStream(Ljava/nio/file/Path;[Ljava/nio/file/LinkOption;)Ljava/nio/file/SecureDirectoryStream;", LIST, RESULT, in(THIS, 0));

    before("java/io/File.renameTo(Ljava/io/File;)Z", DELETE, THIS);
    before("java/io/File.renameTo(Ljava/io/File;)Z", WRITE, 0);
    before("java/io/File.renameTo(Ljava/io/File;)Z", MOVE, THIS, 0);
    before("java/io/File.delete()Z", DELETE, THIS);
    before("java/io/File.deleteOnExit()V", DELETE, THIS);

    after(OLD_LIST, LIST, RESULT, THIS);
    after("java/io/File." + NEW_LIST, LIST, RESULT, THIS);

    for (String type : List.of("java/io/FileOutputStream", "java/io/RandomAccessFile")) {
      before(type + ".write([B)V", "beforeContent(Ljava/lang/String;[B)V", PATH, 0);
      before(type + ".write([BII)V", "beforeContent(Ljava/lang/String;[BII)V", PATH, 0, 1, 2);
    }
    before("java/io/RandomAccessFile.writeBytes(Ljava/lang/String;)V", "beforeContent(Ljava/lang/String;Ljava/lang/String;)V", PATH, 0);
    before("sun/nio/ch/FileChannelImpl.write(Ljava/nio/ByteBuffer;)I", BUFFER, PATH, 0);
    before("sun/nio/ch/FileChannelImpl.write(Ljava/nio/ByteBuffer;J)I", BUFFER, PATH, 0);
    before("sun/nio/ch/FileChannelImpl.write([Ljava/nio/ByteBuffer;II)J", "beforeContent(Ljava/lang/String;[Ljava/nio/ByteBuffer;II)V", PATH, 0, 1, 2);
    // Only since Java 25 does this channel know the path of its file.
    before("sun/nio/ch/SimpleAsynchronousFileChannelImpl.implWrite", BUFFER, PATH, 0);
  }

  /** The path of what an open directory knows as {@code name}, which is an argument. */
  private static Operand in(Operand directory, int name) {
    return (method, code) -> {
      Type entries = Type.getObjectType("sun/nio/fs/UnixDirectoryStream");
      directory.push(method, code);
      code.checkCast(Type.getObjectType(method.type().name()));
      code.getField(Type.getObjectType(method.type().name()), "ds", entries);
      code.invokeVirtual(entries, new Method("directory", "()Lsun/nio/fs/UnixPath;"));
      code.loadArg(name);
      code.invokeVirtual(Type.getObjectType("sun/nio/fs/UnixPath"), new Method("resolve", "(Ljava/nio/file/Path;)Lsun/nio/fs/UnixPath;"));
    };
  }

  /** What the flags with which a file is opened say about {@code use}. */
  private static Operand flag(int argument, String use) {
    return (method, code) -> {
      code.loadArg(argument);
      code.getField(Type.getObjectType("sun/nio/fs/UnixChannelFactory$Flags"), use, Type.BOOLEAN_TYPE);
    };
  }

  /**
   * Later versions of Java have a method of its own for the names in a directory, which the old one calls, and open an
   * archive with a RandomAccessFile.
   */
  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    boolean twice = method.toString().equals(OLD_LIST) && method.type().declares(NEW_LIST)
        || method.toString().equals(ARCHIVE) && !method.type().declares(OLD_ARCHIVE);
    return twice ? visitor : super.add(method, visitor);
  }
}

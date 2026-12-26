import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Enumeration;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/** Archives that are unpacked into a directory. Each file that is written there belongs to a member of the archive. */
final class Archives {
  private Archives() {}

  abstract static class Unpacking extends Use {
    /** An ordinary name. The agent watches it because of the two dots in it. */
    static final String WATCHED = "notes..txt";
    static final String PLAIN = "tea.txt";

    /** The directory to unpack into. */
    final File out() {
      File out = new File(here, "out");
      out.mkdir();
      return out;
    }

    static byte[] content(String member) {
      return ("what " + member + " says").getBytes(StandardCharsets.UTF_8);
    }

    final File zip() throws IOException {
      File file = new File(here, "letters.zip");
      try (ZipOutputStream zip = new ZipOutputStream(new FileOutputStream(file))) {
        for (String name : new String[] {WATCHED, PLAIN}) {
          zip.putNextEntry(new ZipEntry(name));
          zip.write(content(name));
          zip.closeEntry();
        }
      }
      return file;
    }

    final void copy(InputStream from, String member) throws IOException {
      try (OutputStream to = new FileOutputStream(new File(out(), member))) {
        byte[] buffer = new byte[4096];
        for (int count; (count = from.read(buffer)) > 0; ) to.write(buffer, 0, count);
      }
    }

    /** Both members are there now, and each was written for its own name or for none. */
    final void unpacked() throws IOException {
      for (String name : new String[] {WATCHED, PLAIN}) same(new String(content(name), StandardCharsets.UTF_8), text(new File(out(), name)));
      seen("UseFile", "WRITE", new File(out(), WATCHED).getPath(), "ARCHIVE", WATCHED);
      seen("UseFile", "WRITE", new File(out(), PLAIN).getPath(), null, null);
    }
  }

  static final class ZipStream extends Unpacking {
    @Override
    protected void run() throws Exception {
      try (java.util.zip.ZipInputStream zip = new java.util.zip.ZipInputStream(new FileInputStream(zip()))) {
        for (ZipEntry entry; (entry = zip.getNextEntry()) != null; ) copy(zip, entry.getName());
      }
      unpacked();
    }
  }

  static final class JarOfTheJdk extends Unpacking {
    @Override
    protected void run() throws Exception {
      try (java.util.jar.JarFile jar = new java.util.jar.JarFile(zip())) {
        for (Enumeration<java.util.jar.JarEntry> entries = jar.entries(); entries.hasMoreElements(); ) {
          java.util.jar.JarEntry entry = entries.nextElement();
          try (InputStream in = jar.getInputStream(entry)) {
            copy(in, entry.getName());
          }
        }
      }
      unpacked();
    }
  }

  static final class ZipFileSystem extends Unpacking {
    @Override
    protected void run() throws Exception {
      File out = out();
      try (FileSystem zip = FileSystems.newFileSystem(URI.create("jar:" + zip().toURI()), Collections.<String, Object>emptyMap());
          DirectoryStream<Path> members = Files.newDirectoryStream(zip.getPath("/"))) {
        for (Path member : members) Files.copy(member, out.toPath().resolve(member.getFileName().toString()));
      }
      unpacked();
    }
  }

  static final class CommonsCompressZipFile extends Unpacking {
    @Override
    protected void run() throws Exception {
      org.apache.commons.compress.archivers.zip.ZipFile zip = new org.apache.commons.compress.archivers.zip.ZipFile(zip());
      for (Enumeration<org.apache.commons.compress.archivers.zip.ZipArchiveEntry> entries = zip.getEntries(); entries.hasMoreElements(); ) {
        org.apache.commons.compress.archivers.zip.ZipArchiveEntry entry = entries.nextElement();
        try (InputStream in = zip.getInputStream(entry)) {
          copy(in, entry.getName());
        }
      }
      zip.close();
      unpacked();
    }
  }

  /** An archive that is read from its beginning to its end, in each format that can be written as well. */
  abstract static class CommonsCompressStream extends Unpacking {
    abstract String format();

    abstract org.apache.commons.compress.archivers.ArchiveEntry entry(String name, int size);

    @Override
    protected void run() throws Exception {
      File file = new File(here, "letters." + format());
      org.apache.commons.compress.archivers.ArchiveStreamFactory formats = new org.apache.commons.compress.archivers.ArchiveStreamFactory();
      try (OutputStream to = new FileOutputStream(file)) {
        org.apache.commons.compress.archivers.ArchiveOutputStream archive = formats.createArchiveOutputStream(format(), to);
        for (String name : new String[] {WATCHED, PLAIN}) {
          byte[] content = content(name);
          archive.putArchiveEntry(entry(name, content.length));
          archive.write(content);
          archive.closeArchiveEntry();
        }
        archive.finish();
        archive.close();
      }
      try (InputStream from = new java.io.BufferedInputStream(new FileInputStream(file))) {
        org.apache.commons.compress.archivers.ArchiveInputStream archive = formats.createArchiveInputStream(format(), from);
        for (org.apache.commons.compress.archivers.ArchiveEntry entry; (entry = archive.getNextEntry()) != null; ) copy(archive, entry.getName());
        archive.close();
      }
      unpacked();
    }
  }

  static final class CommonsCompressZip extends CommonsCompressStream {
    @Override
    String format() {
      return "zip";
    }

    @Override
    org.apache.commons.compress.archivers.ArchiveEntry entry(String name, int size) {
      return new org.apache.commons.compress.archivers.zip.ZipArchiveEntry(name);
    }
  }

  static final class CommonsCompressTar extends CommonsCompressStream {
    @Override
    String format() {
      return "tar";
    }

    @Override
    org.apache.commons.compress.archivers.ArchiveEntry entry(String name, int size) {
      org.apache.commons.compress.archivers.tar.TarArchiveEntry entry = new org.apache.commons.compress.archivers.tar.TarArchiveEntry(name);
      entry.setSize(size);
      return entry;
    }
  }

  static final class CommonsCompressCpio extends CommonsCompressStream {
    @Override
    String format() {
      return "cpio";
    }

    @Override
    org.apache.commons.compress.archivers.ArchiveEntry entry(String name, int size) {
      org.apache.commons.compress.archivers.cpio.CpioArchiveEntry entry = new org.apache.commons.compress.archivers.cpio.CpioArchiveEntry(name, size);
      entry.setMode(org.apache.commons.compress.archivers.cpio.CpioConstants.C_ISREG | 0644);
      return entry;
    }
  }

  static final class CommonsCompressAr extends CommonsCompressStream {
    @Override
    String format() {
      return "ar";
    }

    @Override
    org.apache.commons.compress.archivers.ArchiveEntry entry(String name, int size) {
      return new org.apache.commons.compress.archivers.ar.ArArchiveEntry(name, size);
    }
  }

  static final class CommonsCompress7z extends Unpacking {
    @Override
    protected void run() throws Exception {
      File file = new File(here, "letters.7z");
      org.apache.commons.compress.archivers.sevenz.SevenZOutputFile to = new org.apache.commons.compress.archivers.sevenz.SevenZOutputFile(file);
      for (String name : new String[] {WATCHED, PLAIN}) {
        org.apache.commons.compress.archivers.sevenz.SevenZArchiveEntry entry = new org.apache.commons.compress.archivers.sevenz.SevenZArchiveEntry();
        entry.setName(name);
        to.putArchiveEntry(entry);
        to.write(content(name));
        to.closeArchiveEntry();
      }
      to.close();
      org.apache.commons.compress.archivers.sevenz.SevenZFile archive = new org.apache.commons.compress.archivers.sevenz.SevenZFile(file);
      for (org.apache.commons.compress.archivers.sevenz.SevenZArchiveEntry entry; (entry = archive.getNextEntry()) != null; ) {
        byte[] content = new byte[(int) entry.getSize()];
        for (int read = 0; read < content.length; ) read += archive.read(content, read, content.length - read);
        copy(new java.io.ByteArrayInputStream(content), entry.getName());
      }
      archive.close();
      unpacked();
    }
  }

  static final class CommonsCompressExpandsZip extends Unpacking {
    @Override
    protected void run() throws Exception {
      new org.apache.commons.compress.archivers.examples.Expander().expand(zip(), out());
      unpacked();
    }
  }

  static final class CommonsCompressExpandsTar extends Unpacking {
    @Override
    protected void run() throws Exception {
      File file = new File(here, "letters.tar");
      try (org.apache.commons.compress.archivers.ArchiveOutputStream tar =
          new org.apache.commons.compress.archivers.tar.TarArchiveOutputStream(new FileOutputStream(file))) {
        for (String name : new String[] {WATCHED, PLAIN}) {
          org.apache.commons.compress.archivers.tar.TarArchiveEntry entry = new org.apache.commons.compress.archivers.tar.TarArchiveEntry(name);
          entry.setSize(content(name).length);
          tar.putArchiveEntry(entry);
          tar.write(content(name));
          tar.closeArchiveEntry();
        }
      }
      new org.apache.commons.compress.archivers.examples.Expander().expand(file, out());
      unpacked();
    }
  }

  static final class AntUnzip extends Unpacking {
    @Override
    protected void run() throws Exception {
      org.apache.tools.ant.taskdefs.Expand unzip = new org.apache.tools.ant.taskdefs.Expand();
      unzip.setProject(new org.apache.tools.ant.Project());
      unzip.setSrc(zip());
      unzip.setDest(out());
      unzip.execute();
      unpacked();
    }
  }

  static final class AntUntar extends Unpacking {
    @Override
    protected void run() throws Exception {
      File file = new File(here, "letters.tar");
      try (org.apache.tools.tar.TarOutputStream tar = new org.apache.tools.tar.TarOutputStream(new FileOutputStream(file))) {
        for (String name : new String[] {WATCHED, PLAIN}) {
          org.apache.tools.tar.TarEntry entry = new org.apache.tools.tar.TarEntry(name);
          entry.setSize(content(name).length);
          tar.putNextEntry(entry);
          tar.write(content(name));
          tar.closeEntry();
        }
      }
      org.apache.tools.ant.taskdefs.Untar untar = new org.apache.tools.ant.taskdefs.Untar();
      untar.setProject(new org.apache.tools.ant.Project());
      untar.setSrc(file);
      untar.setDest(out());
      untar.execute();
      unpacked();
    }
  }

  /** Maven unpacks with this. */
  static final class Plexus extends Unpacking {
    @Override
    protected void run() throws Exception {
      org.codehaus.plexus.archiver.zip.ZipUnArchiver unzip = new org.codehaus.plexus.archiver.zip.ZipUnArchiver(zip());
      // The versions differ in how they get a logger, and all of them can do without a loud one.
      try {
        Class<?> logger = Class.forName("org.codehaus.plexus.logging.Logger");
        Object quiet = Class.forName("org.codehaus.plexus.logging.console.ConsoleLogger").getConstructor(int.class, String.class).newInstance(5, "unzip");
        unzip.getClass().getMethod("enableLogging", logger).invoke(unzip, quiet);
      } catch (ClassNotFoundException | NoSuchMethodException later) {
        // It logs with SLF4J.
      }
      unzip.setDestDirectory(out());
      unzip.extract();
      unpacked();
    }
  }

  static final class Zip4j extends Unpacking {
    @Override
    protected void run() throws Exception {
      new net.lingala.zip4j.ZipFile(zip()).extractAll(out().getPath());
      unpacked();
    }
  }

  static final class Zip4jStream extends Unpacking {
    @Override
    protected void run() throws Exception {
      try (net.lingala.zip4j.io.inputstream.ZipInputStream zip = new net.lingala.zip4j.io.inputstream.ZipInputStream(new FileInputStream(zip()))) {
        for (net.lingala.zip4j.model.LocalFileHeader entry; (entry = zip.getNextEntry()) != null; ) copy(zip, entry.getFileName());
      }
      unpacked();
    }
  }

  /** Its first versions have the same class in another package. */
  static final class Zip4jBefore2 extends Unpacking {
    @Override
    protected void run() throws Exception {
      new net.lingala.zip4j.core.ZipFile(zip()).extractAll(out().getPath());
      unpacked();
    }
  }

  static final class ZtZip extends Unpacking {
    @Override
    protected void run() throws Exception {
      org.zeroturnaround.zip.ZipUtil.unpack(zip(), out());
      unpacked();
    }
  }

  static final class Junrar extends Unpacking {
    /** No free program writes this format. Members that are not compressed take only a few headers. */
    private static byte[] rar() {
      ByteArrayOutputStream file = new ByteArrayOutputStream();
      byte[] mark = {'R', 'a', 'r', '!', 0x1a, 7, 0};
      file.write(mark, 0, mark.length);
      block(file, ByteBuffer.allocate(11).order(ByteOrder.LITTLE_ENDIAN).put((byte) 0x73).putShort((short) 0).putShort((short) 13));
      for (String name : new String[] {WATCHED, PLAIN}) {
        byte[] content = content(name);
        CRC32 sum = new CRC32();
        sum.update(content);
        int size = 32 + name.length();
        block(file, ByteBuffer.allocate(size - 2).order(ByteOrder.LITTLE_ENDIAN).put((byte) 0x74).putShort((short) 0x8000).putShort((short) size)
            .putInt(content.length).putInt(content.length).put((byte) 3).putInt((int) sum.getValue()).putInt(0x5a21_0000).put((byte) 20).put((byte) 0x30)
            .putShort((short) name.length()).putInt(0x81a4).put(name.getBytes(StandardCharsets.US_ASCII)));
        file.write(content, 0, content.length);
      }
      block(file, ByteBuffer.allocate(5).order(ByteOrder.LITTLE_ENDIAN).put((byte) 0x7b).putShort((short) 0x4000).putShort((short) 7));
      return file.toByteArray();
    }

    private static void block(ByteArrayOutputStream file, ByteBuffer header) {
      CRC32 sum = new CRC32();
      sum.update(header.array());
      file.write((int) sum.getValue());
      file.write((int) sum.getValue() >> 8);
      file.write(header.array(), 0, header.capacity());
    }

    @Override
    protected void run() throws Exception {
      File file = new File(here, "letters.rar");
      Files.write(file.toPath(), rar());
      com.github.junrar.Junrar.extract(file, out());
      unpacked();
    }
  }
}

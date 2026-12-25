import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.io.StringReader;
import java.io.StringWriter;
import java.io.Writer;
import java.net.URL;
import java.nio.ByteBuffer;
import java.nio.channels.AsynchronousFileChannel;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import javax.naming.InitialContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.xml.XMLConstants;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamReader;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.stream.StreamResult;
import javax.xml.transform.stream.StreamSource;
import javax.xml.validation.SchemaFactory;
import org.xml.sax.InputSource;
import org.xml.sax.helpers.DefaultHandler;

/** Ways into the platform that the rule cases do not take. Its files are in data and in app, which is what the server serves. */
public final class Platform {
    private static final Path DATA = Paths.get("data").toAbsolutePath();
    private static final Path UPLOADS = Paths.get("app", "uploads");

    public static void main(String[] args) throws Exception {
        Map<String, OperationServer.Operation> all = new TreeMap<>();
        reads(all);
        writes(all);
        others(all);
        OperationServer.serve(all);
    }

    private static void reads(Map<String, OperationServer.Operation> all) {
        all.put("read/RandomAccessFile", request -> {
            try (RandomAccessFile file = new RandomAccessFile(new File(DATA.toFile(), request.getParameter("name")), "r")) {
                return file.readLine();
            }
        });
        all.put("read/FileChannel", request -> {
            try (FileChannel channel = FileChannel.open(DATA.resolve(request.getParameter("name")))) {
                return text(channel);
            }
        });
        all.put("read/byte channel", request -> {
            try (SeekableByteChannel channel = Files.newByteChannel(DATA.resolve(request.getParameter("name")))) {
                return text(channel);
            }
        });
        all.put("read/asynchronous channel", request -> {
            try (AsynchronousFileChannel channel = AsynchronousFileChannel.open(DATA.resolve(request.getParameter("name")))) {
                ByteBuffer buffer = ByteBuffer.allocate(4000);
                return new String(buffer.array(), 0, channel.read(buffer, 0).get(), "UTF-8");
            }
        });
        all.put("read/lines", request -> {
            try (Stream<String> lines = Files.lines(DATA.resolve(request.getParameter("name")))) {
                return lines.collect(Collectors.joining(" "));
            }
        });
        all.put("read/copy out", request -> {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            Files.copy(DATA.resolve(request.getParameter("name")), out);
            return out.toString("UTF-8");
        });
        all.put("read/own URL", request -> {
            try (InputStream in = new URL(DATA.toUri() + request.getParameter("name")).openStream()) {
                return text(in);
            }
        });
        all.put("read/URL", request -> {
            try (InputStream in = new URL(request.getParameter("url")).openStream()) {
                return text(in);
            }
        });
        all.put("walk", request -> {
            try (Stream<Path> found = Files.walk(DATA.resolve(request.getParameter("name")), 1)) {
                return found.map(each -> each.getFileName().toString()).sorted().collect(Collectors.joining(" "));
            }
        });
        all.put("unpack with ZipFile", request -> {
            Path archive = Files.createTempFile(DATA, "upload", ".zip");
            try {
                Files.copy(request.getInputStream(), archive, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                try (ZipFile zip = new ZipFile(archive.toFile())) {
                    for (ZipEntry entry : Collections.list(zip.entries())) {
                        Path target = DATA.resolve("unpacked").resolve(entry.getName());
                        Files.createDirectories(target.getParent());
                        try (InputStream in = zip.getInputStream(entry)) {
                            Files.copy(in, target);
                        }
                    }
                }
            } finally {
                Files.delete(archive);
            }
            return "unpacked";
        });
    }

    private static void writes(Map<String, OperationServer.Operation> all) {
        all.put("write/RandomAccessFile", request -> {
            try (RandomAccessFile file = new RandomAccessFile(new File("app/uploads", request.getParameter("name")), "rw")) {
                file.write(request.getParameter("text").getBytes("UTF-8"));
            }
            return "written";
        });
        all.put("write/FileChannel", request -> {
            try (FileChannel channel = FileChannel.open(UPLOADS.resolve(request.getParameter("name")), StandardOpenOption.CREATE, StandardOpenOption.WRITE)) {
                channel.write(ByteBuffer.wrap(request.getParameter("text").getBytes("UTF-8")));
            }
            return "written";
        });
        all.put("write/asynchronous channel", request -> {
            try (AsynchronousFileChannel channel = AsynchronousFileChannel.open(UPLOADS.resolve(request.getParameter("name")), StandardOpenOption.CREATE, StandardOpenOption.WRITE)) {
                channel.write(ByteBuffer.wrap(request.getParameter("text").getBytes("UTF-8")), 0).get();
            }
            return "written";
        });
        all.put("write/open directory", request -> {
            // The system finds the name below a directory that is open, so a path of the file is never written down.
            try (SecureDirectoryStream<Path> directory = (SecureDirectoryStream<Path>) Files.newDirectoryStream(UPLOADS);
                    SeekableByteChannel channel = directory.newByteChannel(Paths.get(request.getParameter("name")), EnumSet.of(StandardOpenOption.CREATE, StandardOpenOption.WRITE))) {
                channel.write(ByteBuffer.wrap(request.getParameter("text").getBytes("UTF-8")));
            }
            return "written";
        });
        all.put("write/copy in", request -> {
            Files.copy(new ByteArrayInputStream(request.getParameter("text").getBytes("UTF-8")), UPLOADS.resolve(request.getParameter("name")));
            return "written";
        });
        all.put("write/copy a file", request -> {
            Files.copy(UPLOADS.resolve("picture.png"), UPLOADS.resolve(request.getParameter("name")));
            return "copied";
        });
        all.put("write/transfer a file", request -> {
            try (FileChannel from = FileChannel.open(UPLOADS.resolve("picture.png"));
                    FileChannel to = FileChannel.open(UPLOADS.resolve(request.getParameter("name")), StandardOpenOption.CREATE, StandardOpenOption.WRITE)) {
                from.transferTo(0, from.size(), to);
            }
            return "copied";
        });
        all.put("write/member of an archive", request -> {
            Path archive = DATA.resolve("pages.zip").toAbsolutePath();
            Files.deleteIfExists(archive);
            try (FileSystem zip = FileSystems.newFileSystem(java.net.URI.create("jar:" + archive.toUri()), Collections.singletonMap("create", "true"))) {
                Files.write(zip.getPath(request.getParameter("name")), request.getParameter("text").getBytes("UTF-8"));
                String back = new String(Files.readAllBytes(zip.getPath(request.getParameter("name"))), "UTF-8");
                Files.delete(zip.getPath(request.getParameter("name")));
                return back;
            } finally {
                Files.deleteIfExists(archive);
            }
        });
        // A program that makes a page of its own puts the title into it.
        all.put("title/FileWriter", request -> {
            try (Writer page = new FileWriter("app/title.jsp")) {
                page.write(page(request.getParameter("title")));
            }
            return "written";
        });
        all.put("title/RandomAccessFile", request -> {
            try (RandomAccessFile page = new RandomAccessFile("app/title.jsp", "rw")) {
                page.setLength(0);
                page.write(page(request.getParameter("title")).getBytes("UTF-8"));
            }
            return "written";
        });
        all.put("title/FileChannel", request -> {
            Files.write(Paths.get("app", "title.jsp"), page(request.getParameter("title")).getBytes("UTF-8"));
            return "written";
        });
        all.put("delete if it exists", request -> Files.deleteIfExists(UPLOADS.resolve(request.getParameter("name"))));
        all.put("delete an uploaded directory", request -> {
            Path directory = UPLOADS.resolve(request.getParameter("name"));
            List<Path> found;
            try (Stream<Path> below = Files.walk(directory)) {
                found = below.sorted(Collections.reverseOrder()).collect(Collectors.toList());
            }
            for (Path each : found) Files.delete(each);
            return found.size();
        });
    }

    private static void others(Map<String, OperationServer.Operation> all) {
        all.put("run/one text", request -> output(Runtime.getRuntime().exec(request.getParameter("command"))));
        all.put("run/argument of a script", request -> output(new ProcessBuilder(shell("printf %s \"$1\"", "script", request.getParameter("word"))).start()));
        all.put("run/pipeline", request -> {
            List<ProcessBuilder> pipeline = new ArrayList<>();
            pipeline.add(new ProcessBuilder(shell("echo " + request.getParameter("word"))));
            pipeline.add(new ProcessBuilder("sort"));
            // Since Java 9.
            List<?> started = (List<?>) ProcessBuilder.class.getMethod("startPipeline", List.class).invoke(null, pipeline);
            return output((Process) started.get(1));
        });
        all.put("run/Windows", request -> output(new ProcessBuilder("cmd", "/c", "echo " + request.getParameter("word")).start()));

        all.put("look up/link", request -> new InitialContext().lookupLink(request.getParameter("name")));
        all.put("look up/bind", request -> {
            new InitialContext().rebind(request.getParameter("name"), "value");
            return "bound";
        });
        all.put("look up/search", request -> new InitialDirContext().search(request.getParameter("name"), "(uid=1)", new SearchControls()).hasMore());

        all.put("load a library", request -> {
            System.load(new File(request.getParameter("name")).getAbsolutePath());
            return "loaded";
        });

        all.put("parse/own settings", request -> {
            // The document names a DTD beside it, and that names another one.
            return javax.xml.parsers.DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(DATA.resolve("shop.xml").toFile())
                .getDocumentElement().getAttribute(request.getParameter("setting"));
        });
        all.put("parse/SAX", request -> {
            StringBuilder text = new StringBuilder();
            SAXParserFactory.newInstance().newSAXParser().parse(request.getInputStream(), new DefaultHandler() {
                @Override public void characters(char[] letters, int start, int length) {
                    text.append(letters, start, length);
                }
            });
            return text;
        });
        all.put("parse/StAX", request -> {
            XMLStreamReader reader = XMLInputFactory.newInstance().createXMLStreamReader(request.getInputStream());
            StringBuilder text = new StringBuilder();
            while (reader.hasNext()) if (reader.next() == XMLStreamReader.CHARACTERS) text.append(reader.getText());
            return text;
        });
        all.put("parse/stylesheet", request -> {
            StringWriter out = new StringWriter();
            TransformerFactory.newInstance().newTransformer(new StreamSource(request.getInputStream()))
                .transform(new StreamSource(new StringReader("<order><price>12</price></order>")), new StreamResult(out));
            return out;
        });
        all.put("parse/schema", request -> {
            SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI).newSchema(new StreamSource(request.getInputStream()));
            return "read";
        });
        all.put("parse/XPath", request -> javax.xml.xpath.XPathFactory.newInstance().newXPath().evaluate("/order/price", new InputSource(request.getInputStream())));
    }

    private static String page(String title) {
        return "<%@ page contentType=\"text/html\" %>\n<title>" + title + "</title>\n";
    }

    private static String[] shell(String script, String... arguments) {
        List<String> command = new ArrayList<>();
        Collections.addAll(command, "sh", "-c", script);
        Collections.addAll(command, arguments);
        return command.toArray(new String[0]);
    }

    private static String output(Process process) throws Exception {
        String text = text(process.getInputStream()) + text(process.getErrorStream());
        process.waitFor();
        return text;
    }

    private static String text(SeekableByteChannel channel) throws IOException {
        ByteBuffer buffer = ByteBuffer.allocate(4000);
        while (channel.read(buffer) > 0) {}
        return new String(buffer.array(), 0, buffer.position(), "UTF-8");
    }

    private static String text(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[4000];
        for (int n; (n = in.read(buffer)) > 0; ) out.write(buffer, 0, n);
        return out.toString("UTF-8");
    }
}

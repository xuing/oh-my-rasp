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
import java.lang.management.ManagementFactory;
import java.lang.reflect.InvocationTargetException;
import java.net.URL;
import java.nio.ByteBuffer;
import java.nio.channels.AsynchronousFileChannel;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardOpenOption;
import java.nio.file.spi.FileSystemProvider;
import java.security.Provider;
import java.security.Security;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Hashtable;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import javax.naming.Context;
import javax.naming.InitialContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.naming.spi.InitialContextFactory;
import javax.naming.spi.NamingManager;
import javax.script.ScriptContext;
import javax.script.ScriptEngine;
import javax.script.ScriptEngineManager;
import javax.servlet.http.HttpServletRequest;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamReader;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.stream.StreamResult;
import javax.xml.transform.stream.StreamSource;
import javax.xml.validation.SchemaFactory;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Node;
import org.xml.sax.InputSource;
import org.xml.sax.helpers.DefaultHandler;

/** Ways into the platform that the rule cases do not take. Its files are in data and in app, which is what the server serves. */
public final class Platform {
    private static final Path DATA = Paths.get("data").toAbsolutePath();
    private static final Path UPLOADS = Paths.get("app", "uploads");
    /** Does what Files does. A library that works with several file systems asks it. */
    private static final FileSystemProvider SYSTEM = UPLOADS.getFileSystem().provider();

    public static void main(String[] args) throws Exception {
        Map<String, OperationServer.Operation> all = new TreeMap<>();
        reads(all);
        writes(all);
        changes(all);
        others(all);
        all.put("at the end of the stack", request -> atTheEndOfTheStack(all.get(request.getParameter("what")), request));
        OperationServer.serve(all);
    }

    /**
     * Java works out once what a lambda stands for. Where the stack ends that fails, and from then on for good, also without the
     * agent. So what is done there first has none.
     */
    private static final DirectoryStream.Filter<Path> ANY = any -> true;
    private static final int MANY = 1000000;
    private static int most;
    private static int left;
    private static volatile long used;

    /**
     * Does something at the end of the stack, and then each time with a little more room, until it is done or was refused
     * often enough. A client decides how much room there is by how deeply it nests what a program reads.
     */
    private static Object atTheEndOfTheStack(OperationServer.Operation operation, HttpServletRequest request) throws Throwable {
        for (int i = most == 0 ? 400 : 20; i > 0; i--) {  // the JVM makes the calls smaller once it knows them well
            try {
                below(MANY, any -> null, request, 1, 2, 3, 4, 5, 6, 7, 8);
            } catch (StackOverflowError end) {
                most = Math.max(most, MANY - left);
            }
        }
        Throwable refused = null;
        for (int calls = most, refusals = 0; calls > 0 && refusals < 200; calls--) {
            try {
                return below(calls, operation, request, 1, 2, 3, 4, 5, 6, 7, 8);
            } catch (StackOverflowError end) {
                // It needs more room.
            } catch (Throwable failure) {
                refused = failure;
                refusals++;
            }
        }
        throw refused;
    }

    /** The numbers are needed after the call. So each call keeps them on the stack, and it takes fewer calls to get to its end. */
    private static Object below(int calls, OperationServer.Operation operation, HttpServletRequest request,
            long a, long b, long c, long d, long e, long f, long g, long h) throws Throwable {
        left = calls;
        Object done = calls == 0 ? operation.run(request) : below(calls - 1, operation, request, b, c, d, e, f, g, h, a);
        used = a ^ b ^ c ^ d ^ e ^ f ^ g ^ h;
        return done;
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
        all.put("read/URL in plain letters", request -> {
            request.setCharacterEncoding("UTF-8");
            try (InputStream in = new URL(Normalizer.normalize(request.getParameter("url"), Normalizer.Form.NFKC)).openStream()) {
                return text(in);
            }
        });
        all.put("read/once", request -> {
            try (InputStream in = Files.newInputStream(UPLOADS.resolve(request.getParameter("name")), StandardOpenOption.DELETE_ON_CLOSE)) {
                return text(in);
            }
        });
        all.put("read/archive", request -> {
            try (ZipFile zip = new ZipFile(new File(DATA.toFile(), request.getParameter("name")))) {
                return zip.entries().nextElement().getName();
            }
        });
        all.put("list/file system", request -> {
            try (DirectoryStream<Path> found = SYSTEM.newDirectoryStream(UPLOADS.resolve(request.getParameter("name")), ANY)) {
                return names(found);
            }
        });
        all.put("list/open directory", request -> {
            try (SecureDirectoryStream<Path> directory = opened(UPLOADS); DirectoryStream<Path> found = directory.newDirectoryStream(Paths.get(request.getParameter("name")))) {
                return names(found);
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
            try (SecureDirectoryStream<Path> directory = opened(UPLOADS);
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
        all.put("title/RandomAccessFile as text", request -> {
            try (RandomAccessFile page = new RandomAccessFile("app/title.jsp", "rw")) {
                page.setLength(0);
                page.writeBytes(page(request.getParameter("title")));
            }
            return "written";
        });
        all.put("title/FileChannel", request -> {
            Files.write(Paths.get("app", "title.jsp"), page(request.getParameter("title")).getBytes("UTF-8"));
            return "written";
        });
        all.put("title/FileChannel at a place", request -> {
            try (FileChannel page = FileChannel.open(Paths.get("app", "title.jsp"), StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                page.write(ByteBuffer.wrap(page(request.getParameter("title")).getBytes("UTF-8")), 0);
            }
            return "written";
        });
        all.put("title/asynchronous channel", request -> {
            try (AsynchronousFileChannel page = AsynchronousFileChannel.open(Paths.get("app", "title.jsp"), StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                page.write(ByteBuffer.wrap(page(request.getParameter("title")).getBytes("UTF-8")), 0).get();
            }
            return "written";
        });
        all.put("title/FileChannel with several buffers", request -> {
            ByteBuffer[] parts = {ByteBuffer.wrap("<title>".getBytes("UTF-8")), ByteBuffer.wrap(request.getParameter("title").getBytes("UTF-8")), ByteBuffer.wrap("</title>".getBytes("UTF-8"))};
            try (FileChannel page = FileChannel.open(Paths.get("app", "title.jsp"), StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                page.write(parts);
            }
            return "written";
        });
        all.put("dump the memory", request -> {
            // No two dumps are the same, and nobody compares what is in the directory of the server.
            File dump = new File("tomcat", request.getParameter("name"));
            ManagementFactory.getPlatformMXBean(com.sun.management.HotSpotDiagnosticMXBean.class).dumpHeap(dump.getPath(), true);
            return "dumped";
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

    /** Files get other names or go away, without a call of Files or File. */
    private static void changes(Map<String, OperationServer.Operation> all) {
        all.put("make a file", request -> new File("app/uploads", request.getParameter("name")).createNewFile());
        all.put("change/copy", request -> {
            SYSTEM.copy(UPLOADS.resolve(request.getParameter("from")), UPLOADS.resolve(request.getParameter("name")));
            return "changed";
        });
        all.put("change/move", request -> {
            SYSTEM.move(UPLOADS.resolve(request.getParameter("from")), UPLOADS.resolve(request.getParameter("name")));
            return "changed";
        });
        all.put("change/link", request -> {
            SYSTEM.createLink(UPLOADS.resolve(request.getParameter("name")), UPLOADS.resolve(request.getParameter("from")));
            return "changed";
        });
        all.put("change/symbolic link", request -> {
            SYSTEM.createSymbolicLink(UPLOADS.resolve(request.getParameter("name")), UPLOADS.resolve(request.getParameter("from")).toAbsolutePath());
            return "changed";
        });
        all.put("change/move in an open directory", request -> {
            try (SecureDirectoryStream<Path> directory = opened(UPLOADS)) {
                directory.move(Paths.get(request.getParameter("from")), directory, Paths.get(request.getParameter("name")));
            }
            return "changed";
        });
        all.put("delete/file system", request -> {
            SYSTEM.delete(UPLOADS.resolve(request.getParameter("name")));
            return "deleted";
        });
        all.put("delete/file system, if it exists", request -> SYSTEM.deleteIfExists(UPLOADS.resolve(request.getParameter("name"))));
        all.put("delete/open directory", request -> {
            try (SecureDirectoryStream<Path> directory = opened(UPLOADS)) {
                directory.deleteFile(Paths.get(request.getParameter("name")));
            }
            return "deleted";
        });
        all.put("delete/directory in an open directory", request -> {
            Files.createDirectories(UPLOADS.resolve("empty"));
            Files.createDirectories(DATA.resolve("empty"));
            try (SecureDirectoryStream<Path> directory = opened(UPLOADS)) {
                directory.deleteDirectory(Paths.get(request.getParameter("name")));
            }
            return "deleted";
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
        all.put("look up/list", request -> {
            // As a server does that brings an InitialContext of its own.
            String name = request.getParameter("name");
            return NamingManager.getURLContext(name.substring(0, name.indexOf(':')), new Hashtable<>()).listBindings(name).hasMore();
        });
        all.put("look up/own directory", request -> {
            // The settings of the program do not say where the directory is. Its own code knows that, and does not ask.
            Hashtable<String, Object> settings = new Hashtable<String, Object>() {
                private static final long serialVersionUID = 1;
                @Override public synchronized Object get(Object name) {
                    if (name.equals(Context.PROVIDER_URL)) throw new IllegalStateException("where the directory is");
                    return super.get(name);
                }
            };
            settings.put(Context.INITIAL_CONTEXT_FACTORY, Own.class.getName());
            return NamingManager.getInitialContext(settings);
        });

        all.put("load a library", request -> {
            System.load(new File(request.getParameter("name")).getAbsolutePath());
            return "loaded";
        });

        all.put("call a library", request -> {
            // Since Java 21. The program names the library when the request does not.
            Class<?> arena = Class.forName("java.lang.foreign.Arena");
            Class<?> library = Class.forName("java.lang.foreign.SymbolLookup");
            String name = request.getParameter("name");
            Object found = library.getMethod("libraryLookup", String.class, arena)
                .invoke(null, name == null ? "libm.so.6" : new File(name).getAbsolutePath(), arena.getMethod("global").invoke(null));
            return ((Optional<?>) library.getMethod("find", String.class).invoke(found, request.getParameter("function"))).isPresent();
        });
        all.put("open a store of keys", request -> {
            // The keys are on a device, and a library of its maker knows how to ask for them. This program has only one that
            // cannot do that, but Java opens a library before it looks what the library can do.
            String name = request.getParameter("name");
            File file = name == null ? new File(System.getProperty("sun.boot.library.path"), System.mapLibraryName("java")) : new File(name);
            String settings = "--name = shop\\n" + request.getParameter("setting") + " = " + file.getAbsolutePath();
            try {
                return keys(settings);
            } catch (InvocationTargetException failure) {
                Throwable reason = failure;
                while (reason.getCause() != null) reason = reason.getCause();
                if (String.valueOf(reason.getMessage()).contains("C_GetFunctionList")) return "a library without keys";
                throw failure;
            }
        });

        all.put("ask a document", request -> {
            // Since Java 9.
            return XPath.class.getMethod("evaluateExpression", String.class, InputSource.class, Class.class)
                .invoke(XPathFactory.newInstance().newXPath(), phoneOf(request.getParameter("name")), new InputSource(DATA.resolve("people.xml").toUri().toString()), String.class);
        });
        all.put("ask a document by itself", request -> {
            // Only Java 8 has what the W3C wants for this, and only for a program that brings the interface: xml-apis.jar has it.
            Document people = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(DATA.resolve("people.xml").toFile());
            Object evaluator = people.getFeature("+XPath", "3.0");
            Object answer = evaluator.getClass().getMethod("evaluate", String.class, Node.class, Class.forName("org.w3c.dom.xpath.XPathNSResolver"), short.class, Object.class)
                .invoke(evaluator, phoneOf(request.getParameter("name")), people, null, (short) 2, null);
            return Class.forName("org.w3c.dom.xpath.XPathResult").getMethod("getStringValue").invoke(answer);
        });
        all.put("calculate", request -> {
            // Until Java 14. The object that holds the variables of a script can run another one.
            ScriptEngine engine = new ScriptEngineManager().getEngineByName("nashorn");
            engine.eval("var price = 12");
            Object variables = engine.getBindings(ScriptContext.ENGINE_SCOPE);
            return variables.getClass().getMethod("eval", String.class).invoke(variables, "price * " + request.getParameter("count"));
        });

        all.put("parse/own settings", request -> {
            // The document names a DTD beside it, and that names another one.
            return DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(DATA.resolve("shop.xml").toFile())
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
        all.put("parse/XPath", request -> XPathFactory.newInstance().newXPath().evaluate("/order/price", new InputSource(request.getInputStream())));
    }

    /** Opens the directory of the program, which is empty. */
    public static final class Own implements InitialContextFactory {
        @Override public Context getInitialContext(Hashtable<?, ?> settings) {
            return null;
        }
    }

    private static String phoneOf(String name) {
        return "/people/person[name='" + name + "']/phone";
    }

    private static Object keys(String settings) throws Exception {
        try {
            return Provider.class.getMethod("configure", String.class).invoke(Security.getProvider("SunPKCS11"), settings);
        } catch (NoSuchMethodException before9) {
            return Class.forName("sun.security.pkcs11.SunPKCS11").getConstructor(String.class).newInstance(settings);
        }
    }

    private static SecureDirectoryStream<Path> opened(Path directory) throws IOException {
        return (SecureDirectoryStream<Path>) Files.newDirectoryStream(directory);
    }

    private static String names(DirectoryStream<Path> found) {
        List<String> names = new ArrayList<>();
        for (Path each : found) names.add(each.getFileName().toString());
        Collections.sort(names);
        return String.join(" ", names);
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

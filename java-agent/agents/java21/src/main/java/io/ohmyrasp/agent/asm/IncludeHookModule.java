package io.ohmyrasp.agent.asm;

import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * A document makes the program that reads it open something else: an entity of XML, a schema, another stylesheet, a
 * picture, or an attachment of a message.
 */
final class IncludeHookModule extends HookTable {
  /** What is named, and the document that names it: its address, or something that knows it. */
  private static final String REFERENCE = "beforeReference(Ljava/lang/Object;Ljava/lang/Object;)V";
  private static final String SAXON_REQUEST = "net/sf/saxon/lib/ResourceRequest";

  private static final Argument NAME = new Argument("String", false);
  private static final Argument SOURCE = new Argument("XMLInputSource", false);
  private static final Argument DEFINITION = new Argument("Definition", false);
  private static final Operand NOTHING = (method, code) -> code.visitInsn(Opcodes.ACONST_NULL);

  IncludeHookModule() {
    given("beforeAttachment(Ljava/lang/Object;)V", "*/activation/URLDataSource URL <init>");

    // Stylesheets and queries of Saxon.
    before("net/sf/saxon/lib/StandardURIResolver.resolve", REFERENCE, 0, 1);
    before("net/sf/saxon/lib/DirectResourceResolver.resolve", REFERENCE, saxonAsks("uri"), saxonAsks("baseUri"));
    before("net/sf/saxon/lib/CatalogResourceResolver.resolve", REFERENCE, saxonAsks("uri"), saxonAsks("baseUri"));
    before("net/sf/saxon/lib/StandardUnparsedTextResolver.resolve", REFERENCE, 0, NOTHING);
    // Descriptions of services and their schemas.
    before("org/apache/cxf/wsdl11/*.getImportInputSource", REFERENCE, 1, 0);
    before("*URIResolver.resolveEntity(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Lorg/xml/sax/InputSource;", REFERENCE, 1, 2);
    before("*/ws/wsdl/parser/RuntimeWSDLParser.parseImport(Ljava/net/URL;)V", REFERENCE, 0, NOTHING);
    // Drawings and pages.
    before("org/apache/batik/bridge/UserAgentAdapter.checkLoadExternalResource", REFERENCE, 0, 1);
    before("org/apache/fop/apps/FOURIResolver.resolve", REFERENCE, 0, 1);
    for (String method : new String[] {"org/apache/fop/apps/io/InternalResourceResolver.getResource", "*/xhtmlrenderer/swing/NaiveUserAgent.getCSSResource",
        "*/xhtmlrenderer/swing/NaiveUserAgent.getImageResource", "*/xhtmlrenderer/swing/NaiveUserAgent.getBinaryResource",
        "*/xhtmlrenderer/pdf/ITextUserAgent.getImageResource", "com/openhtmltopdf/swing/NaiveUserAgent.getCSSResource",
        "com/openhtmltopdf/swing/NaiveUserAgent.getBinaryResource", "com/openhtmltopdf/pdfboxout/PdfBoxUserAgent.getImageResource",
        "com/itextpdf/tool/xml/net/ImageRetrieve.retrieveImage", "com/itextpdf/tool/xml/net/FileRetrieveImpl.processFromHref",
        "*/resolver/resource/ResourceResolver.retrieve*"}) {
      before(method, REFERENCE, NAME, THIS);
    }
  }

  private static Operand saxonAsks(String field) {
    return new Operand() {
      @Override
      public boolean isIn(Target method) {
        return method.descriptor().startsWith("(L" + SAXON_REQUEST + ";)");
      }

      @Override
      public void push(Target method, EntryAdvice code) {
        code.loadArg(0);
        code.visitFieldInsn(Opcodes.GETFIELD, SAXON_REQUEST, field, "Ljava/lang/String;");
      }
    };
  }

  /** Every parser of XML in use is Xerces, in the platform or as a library. */
  private static boolean opensEntities(String type) {
    return isInPlatformOr(type, "xerces/", "impl/XMLEntityManager", "xinclude/XIncludeTextReader");
  }

  /** The engines for stylesheets in the platform and in Xalan. They find out what a reference means in the same way. */
  private static boolean opensStylesheets(String type) {
    return isInPlatformOr(type, "xalan/", "xsltc/compiler/Import", "xsltc/compiler/Include", "xsltc/dom/LoadDocument", "processor/ProcessorInclude")
        || type.equals("org/apache/xpath/SourceTreeManager");
  }

  private static boolean isInPlatformOr(String type, String library, String... names) {
    for (String name : names) if (type.endsWith('/' + library + name) || type.endsWith('/' + library + "internal/" + name)) return true;
    return false;
  }

  private static boolean opensOthers(String type) {
    return type.equals("com/ibm/wsdl/xml/WSDLReaderImpl") || type.endsWith("/html/simpleparser/HTMLWorker") || type.endsWith("/html/simpleparser/ElementFactory");
  }

  @Override
  public boolean names(String className) {
    return super.names(className) || opensEntities(className) || opensStylesheets(className) || opensOthers(className);
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    MethodVisitor added = super.add(method, visitor);
    String type = method.type().name();
    boolean entities = opensEntities(type) && SOURCE.isIn(method);
    boolean stylesheets = opensStylesheets(type);
    if (!entities && !stylesheets && !opensOthers(type)) return added;
    return new EntryAdvice(method, added) {
      @Override
      public void visitMethodInsn(int opcode, String owner, String name, String descriptor, boolean isInterface) {
        if (entities && owner.equals("java/net/URL") && name.equals("openConnection") && descriptor.equals("()Ljava/net/URLConnection;")) {
          // By now the parser knows that nobody else provides the entity, and what its address is in full.
          dup();
          (NAME.isIn(method) ? NAME : NOTHING).push(method, this);
          SOURCE.push(method, this);
          // The platform does not let other modules ask for it.
          super.visitMethodInsn(Opcodes.INVOKEVIRTUAL, SOURCE.typeIn(method), "getBaseSystemId", "()Ljava/lang/String;", false);
          invokeHook("beforeEntity(Ljava/net/URL;Ljava/lang/String;Ljava/lang/String;)V");
        } else if (stylesheets && owner.endsWith("/SystemIDResolver") && descriptor.startsWith("(Ljava/lang/String;Ljava/lang/String;)")) {
          dup2();
          invokeHook(REFERENCE);
        } else if (name.equals("getContentAsInputStream") && DEFINITION.isIn(method)) {
          dup();
          DEFINITION.push(method, this);
          invokeHook(REFERENCE);
        } else if (owner.endsWith("/text/Image") && name.equals("getInstance") && descriptor.startsWith("(Ljava/lang/String;)")) {
          dup();
          NOTHING.push(method, this);
          invokeHook(REFERENCE);
        }
        super.visitMethodInsn(opcode, owner, name, descriptor, isInterface);
      }
    };
  }
}

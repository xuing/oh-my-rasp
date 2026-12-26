import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.file.Files;
import javax.imageio.ImageIO;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.stream.StreamResult;
import javax.xml.transform.stream.StreamSource;
import javax.xml.validation.SchemaFactory;
import org.w3c.dom.Document;

/** Documents that name other documents or pictures, which are opened with them. */
final class Documents {
  private Documents() {}

  abstract static class Naming extends Use {
    /** What a document names was opened for it. */
    static void named(File file) {
      seen("Include", null, file.toURI().toString(), "DOCUMENT", null);
    }

    /** It may also be somewhere else, as long as everybody can get at it. */
    static void namedAsSchema(File file) {
      seen("Include", "DEFINITION ", file.toURI().toString(), "DOCUMENT", null);
    }

    final File picture() throws IOException {
      File file = new File(here, "cup.png");
      ImageIO.write(new BufferedImage(8, 8, BufferedImage.TYPE_INT_RGB), "png", file);
      return file;
    }
  }

  // ---- XML, with the parser of the JDK or with Xerces ----

  static final class XInclude extends Naming {
    @Override
    protected void run() throws Exception {
      File part = file("part.xml", "<part>tea</part>");
      File note = file("note.txt", "green");
      File order = file("order.xml", "<order xmlns:xi='http://www.w3.org/2001/XInclude'><xi:include href='part.xml'/><xi:include href='note.txt' parse='text'/></order>");
      DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
      factory.setNamespaceAware(true);
      factory.setXIncludeAware(true);
      same("teagreen", factory.newDocumentBuilder().parse(order).getDocumentElement().getTextContent());
      named(part);
      named(note);
    }
  }

  static final class SchemaImport extends Naming {
    @Override
    protected void run() throws Exception {
      File types = file("types.xsd", "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema' targetNamespace='urn:types'><xs:simpleType name='name'><xs:restriction base='xs:string'/></xs:simpleType></xs:schema>");
      File more = file("more.xsd", "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:element name='note' type='xs:string'/></xs:schema>");
      File schema = file("order.xsd", "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema' xmlns:t='urn:types'><xs:import namespace='urn:types' schemaLocation='types.xsd'/><xs:include schemaLocation='more.xsd'/><xs:element name='order' type='t:name'/></xs:schema>");
      SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI).newSchema(schema).newValidator().validate(new StreamSource(new StringReader("<order>tea</order>")));
      namedAsSchema(types);
      namedAsSchema(more);
    }
  }

  /** The document says itself which schema it follows. */
  static final class SchemaLocation extends Naming {
    @Override
    protected void run() throws Exception {
      File schema = file("order.xsd", "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:element name='order' type='xs:string'/></xs:schema>");
      File order = file("order.xml", "<order xmlns:xsi='http://www.w3.org/2001/XMLSchema-instance' xsi:noNamespaceSchemaLocation='order.xsd'>tea</order>");
      DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
      factory.setNamespaceAware(true);
      factory.setValidating(true);
      factory.setAttribute("http://java.sun.com/xml/jaxp/properties/schemaLanguage", XMLConstants.W3C_XML_SCHEMA_NS_URI);
      same("tea", factory.newDocumentBuilder().parse(order).getDocumentElement().getTextContent());
      namedAsSchema(schema);
    }
  }

  // ---- XSLT, with the engine of the JDK, Xalan or Saxon ----

  static final class Stylesheet extends Naming {
    @Override
    protected void run() throws Exception {
      String head = "<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'>";
      File base = file("base.xsl", head + "<xsl:template match='order'>order</xsl:template></xsl:stylesheet>");
      File note = file("note.xsl", head + "<xsl:template match='note'>note</xsl:template></xsl:stylesheet>");
      File prices = file("prices.xml", "<prices><tea>3</tea></prices>");
      File sheet = file("sheet.xsl", head + "<xsl:import href='base.xsl'/><xsl:include href='note.xsl'/><xsl:output method='text'/>"
          + "<xsl:template match='/'><xsl:apply-templates/><xsl:value-of select=\"document('prices.xml')/prices/tea\"/></xsl:template></xsl:stylesheet>");
      StringWriter out = new StringWriter();
      TransformerFactory.newInstance().newTransformer(new StreamSource(sheet)).transform(new StreamSource(new StringReader("<order/>")), new StreamResult(out));
      same("order3", out.toString());
      named(base);
      named(note);
      named(prices);
    }
  }

  static final class SaxonQuery extends Naming {
    @Override
    protected void run() throws Exception {
      File prices = file("prices.xml", "<prices><tea>3</tea></prices>");
      File note = file("note.txt", "green");
      net.sf.saxon.Configuration configuration = new net.sf.saxon.Configuration();
      net.sf.saxon.query.StaticQueryContext context = configuration.newStaticQueryContext();
      context.setBaseURI(here.toURI().toString());
      Object tea = context.compileQuery("concat(doc('prices.xml')/prices/tea, unparsed-text('note.txt'))").evaluateSingle(new net.sf.saxon.query.DynamicQueryContext(configuration));
      same("3green", tea.toString());
      named(prices);
      named(note);
    }
  }

  // ---- Descriptions of services ----

  abstract static class Service extends Naming {
    @Override
    protected final void run() throws Exception {
      File types = file("types.xsd", "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema' targetNamespace='urn:types'/>");
      File messages = file("messages.wsdl", "<definitions xmlns='http://schemas.xmlsoap.org/wsdl/' targetNamespace='urn:messages'><message name='order'/></definitions>");
      File shop = file("shop.wsdl", "<definitions xmlns='http://schemas.xmlsoap.org/wsdl/' targetNamespace='urn:shop'><import namespace='urn:messages' location='messages.wsdl'/>"
          + "<types><xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:import namespace='urn:types' schemaLocation='types.xsd'/></xs:schema></types>"
          + "<service name='Shop'/></definitions>");
      read(shop);
      named(messages);
      if (readsTypes()) named(types);
    }

    abstract void read(File shop) throws Exception;

    boolean readsTypes() {
      return true;
    }
  }

  static final class Wsdl4j extends Service {
    @Override
    void read(File shop) throws Exception {
      javax.wsdl.xml.WSDLReader reader = javax.wsdl.factory.WSDLFactory.newInstance().newWSDLReader();
      reader.setFeature("javax.wsdl.verbose", false);
      same(1, reader.readWSDL(shop.toURI().toString()).getImports().size());
    }
  }

  static final class Cxf extends Service {
    @Override
    void read(File shop) throws Exception {
      same(1, new org.apache.cxf.wsdl11.WSDLManagerImpl().getDefinition(shop.toURI().toString()).getImports().size());
    }
  }

  /** It reads only the services, not what the messages are made of. */
  static final class JaxWs extends Service {
    @Override
    void read(File shop) throws Exception {
      javax.xml.namespace.QName name = new javax.xml.namespace.QName("urn:shop", "Shop");
      same(name, javax.xml.ws.Service.create(shop.toURI().toURL(), name).getServiceName());
    }

    @Override
    boolean readsTypes() {
      return false;
    }
  }

  static final class XmlSchemaOfApache extends Naming {
    @Override
    protected void run() throws Exception {
      File types = file("types.xsd", "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema' targetNamespace='urn:types'/>");
      File schema = file("order.xsd", "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:import namespace='urn:types' schemaLocation='types.xsd'/></xs:schema>");
      org.apache.ws.commons.schema.XmlSchemaCollection schemas = new org.apache.ws.commons.schema.XmlSchemaCollection();
      schemas.setBaseUri(here.toURI().toString());
      DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
      factory.setNamespaceAware(true);
      schemas.read(factory.newDocumentBuilder().parse(schema).getDocumentElement(), schema.toURI().toString());
      named(types);
    }
  }

  // ---- Pictures and pages ----

  static final class Batik extends Naming {
    @Override
    protected void run() throws Exception {
      File picture = picture();
      File shapes = file("shapes.svg", "<svg xmlns='http://www.w3.org/2000/svg'><rect id='box' width='4' height='4'/></svg>");
      File drawing = file("drawing.svg", "<svg xmlns='http://www.w3.org/2000/svg' xmlns:xlink='http://www.w3.org/1999/xlink' width='16' height='16'>"
          + "<image xlink:href='cup.png' width='8' height='8'/><use xlink:href='shapes.svg#box'/></svg>");
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      new org.apache.batik.transcoder.image.PNGTranscoder().transcode(
          new org.apache.batik.transcoder.TranscoderInput(drawing.toURI().toString()), new org.apache.batik.transcoder.TranscoderOutput(out));
      same(true, out.size() > 0);
      named(picture);
      seen("Include", null, shapes.toURI() + "#box", "DOCUMENT", null);
    }
  }

  static final class Fop extends Naming {
    @Override
    protected void run() throws Exception {
      File picture = picture();
      File sheet = file("sheet.fo", "<fo:root xmlns:fo='http://www.w3.org/1999/XSL/Format'><fo:layout-master-set><fo:simple-page-master master-name='page'><fo:region-body/></fo:simple-page-master></fo:layout-master-set>"
          + "<fo:page-sequence master-reference='page'><fo:flow flow-name='xsl-region-body'><fo:block><fo:external-graphic src='url(cup.png)'/></fo:block></fo:flow></fo:page-sequence></fo:root>");
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      org.apache.fop.apps.Fop fop = factory().newFop("application/pdf", out);
      TransformerFactory.newInstance().newTransformer().transform(new StreamSource(sheet), new javax.xml.transform.sax.SAXResult(fop.getDefaultHandler()));
      same(true, out.size() > 0);
      named(picture);
    }

    private org.apache.fop.apps.FopFactory factory() throws Exception {
      try {
        return org.apache.fop.apps.FopFactory.newInstance(here.toURI());
      } catch (NoSuchMethodError old) {
        Object factory = org.apache.fop.apps.FopFactory.class.getMethod("newInstance").invoke(null);
        factory.getClass().getMethod("setBaseURL", String.class).invoke(factory, here.toURI().toString());
        return (org.apache.fop.apps.FopFactory) factory;
      }
    }
  }

  abstract static class Page extends Naming {
    final File page() throws IOException {
      return file("page.html", "<html><head><link rel='stylesheet' type='text/css' href='page.css'/></head><body><p>tea</p><img src='cup.png' alt='a cup'/></body></html>");
    }

    final File style() throws IOException {
      return file("page.css", "p { color: green }");
    }
  }

  static final class FlyingSaucer extends Page {
    @Override
    protected void run() throws Exception {
      File picture = picture();
      File style = style();
      org.xhtmlrenderer.pdf.ITextRenderer renderer = new org.xhtmlrenderer.pdf.ITextRenderer();
      Document page = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(page());
      renderer.setDocument(page, here.toURI().toString());
      renderer.layout();
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      renderer.createPDF(out);
      same(true, out.size() > 0);
      named(picture);
      named(style);
    }
  }

  static final class OpenHtmlToPdf extends Page {
    @Override
    protected void run() throws Exception {
      File picture = picture();
      File style = style();
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      com.openhtmltopdf.pdfboxout.PdfRendererBuilder builder = new com.openhtmltopdf.pdfboxout.PdfRendererBuilder();
      builder.withHtmlContent(text(page()), here.toURI().toString());
      builder.toStream(out);
      builder.run();
      same(true, out.size() > 0);
      named(picture);
      named(style);
    }
  }

  /** The class for pages in OpenPDF and in the last free iText. */
  static final class HtmlWorker extends Page {
    @Override
    protected void run() throws Exception {
      File picture = picture();
      com.lowagie.text.Document document = new com.lowagie.text.Document();
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      com.lowagie.text.pdf.PdfWriter.getInstance(document, out);
      document.open();
      new com.lowagie.text.html.simpleparser.HTMLWorker(document).parse(new StringReader("<p>tea</p><img src='" + picture + "'/>"));
      document.close();
      seen("Include", null, picture.getPath(), "DOCUMENT", null);
    }
  }

  static final class XmlWorker extends Page {
    @Override
    protected void run() throws Exception {
      File picture = picture();
      com.itextpdf.text.Document document = new com.itextpdf.text.Document();
      com.itextpdf.text.pdf.PdfWriter writer = com.itextpdf.text.pdf.PdfWriter.getInstance(document, new ByteArrayOutputStream());
      document.open();
      com.itextpdf.tool.xml.XMLWorkerHelper.getInstance().parseXHtml(writer, document,
          new StringReader("<html><body><p>tea</p><img src='" + picture.toURI() + "' alt='a cup'/></body></html>"));
      document.close();
      named(picture);
    }
  }

  static final class Html2Pdf extends Page {
    @Override
    protected void run() throws Exception {
      File picture = picture();
      File style = style();
      File pdf = new File(here, "page.pdf");
      com.itextpdf.html2pdf.HtmlConverter.convertToPdf(page(), pdf);
      same(true, Files.size(pdf.toPath()) > 0);
      named(picture);
      named(style);
    }
  }
}

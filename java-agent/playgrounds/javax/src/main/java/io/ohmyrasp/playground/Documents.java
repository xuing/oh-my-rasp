package io.ohmyrasp.playground;

import java.beans.XMLDecoder;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;

/** Documents that say which classes to create or which files to read. */
final class Documents {
  private Documents() {}

  static String object(String data) throws IOException {
    if (data.isEmpty()) return "nothing sent";
    try (ObjectInputStream input = new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(data)))) {
      return "read " + input.readObject();
    } catch (ClassNotFoundException | IOException failure) {
      return "tried, and got " + failure;
    }
  }

  static String bean(String document) {
    try (XMLDecoder decoder = new XMLDecoder(new ByteArrayInputStream(document.getBytes(StandardCharsets.UTF_8)))) {
      return "read " + decoder.readObject();
    }
  }

  static String xml(String document) throws IOException, ParserConfigurationException, SAXException {
    return DocumentBuilderFactory.newInstance().newDocumentBuilder()
        .parse(new InputSource(new StringReader(document))).getDocumentElement().getTextContent();
  }
}

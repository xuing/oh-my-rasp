import com.thoughtworks.xstream.XStream;
import com.thoughtworks.xstream.io.xml.DomDriver;
import com.thoughtworks.xstream.security.AnyTypePermission;

/** Allows all types, as programs do that were written before XStream had a list. */
public final class Xstream implements Library {
  @Override public String run(String text) {
    XStream xstream = new XStream(new DomDriver());
    xstream.addPermission(AnyTypePermission.ANY);
    return "read " + xstream.fromXML(text);
  }
}

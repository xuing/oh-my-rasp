package io.ohmyrasp.agent.asm;

import com.cedarsoftware.io.JsonIo;
import com.esotericsoftware.kryo.io.Input;
import com.esotericsoftware.kryo.io.Output;
import io.ohmyrasp.agent.asm.TypeNamesTest.Format;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import org.jboss.marshalling.Marshalling;
import org.jboss.marshalling.MarshallingConfiguration;

/** Formats that name the types of their objects, each used as its documentation shows. */
final class TypeNames {
  private TypeNames() {}

  /** A format for people. What a library would write is written here. */
  abstract static class Text implements Format {
    private final String text;

    Text(String text) {
      this.text = text;
    }

    @Override
    public final byte[] write(Object object) {
      return text.replace("TYPE", object.getClass().getName()).getBytes(StandardCharsets.UTF_8);
    }

    @Override
    public final Object read(byte[] data) throws Exception {
      return read(new String(data, StandardCharsets.UTF_8));
    }

    abstract Object read(String text) throws Exception;
  }

  static final class Kryo implements Format {
    private final com.esotericsoftware.kryo.Kryo kryo = new com.esotericsoftware.kryo.Kryo();

    Kryo() {
      kryo.setRegistrationRequired(false);
    }

    @Override
    public byte[] write(Object object) {
      var out = new Output(64, -1);
      kryo.writeClassAndObject(out, object);
      return out.toBytes();
    }

    @Override
    public Object read(byte[] data) {
      return kryo.readClassAndObject(new Input(data));
    }
  }

  static final class Hessian implements Format {
    @Override
    public byte[] write(Object object) throws IOException {
      var bytes = new ByteArrayOutputStream();
      var out = new com.caucho.hessian.io.Hessian2Output(bytes);
      out.writeObject(object);
      out.flush();
      return bytes.toByteArray();
    }

    @Override
    public Object read(byte[] data) throws IOException {
      return new com.caucho.hessian.io.Hessian2Input(new ByteArrayInputStream(data)).readObject();
    }
  }

  /** Dubbo names the type of a parameter that the caller has no class for. */
  static final class Dubbo extends Text {
    Dubbo() {
      super("TYPE");
    }

    @Override
    Object read(String type) {
      return org.apache.dubbo.common.utils.PojoUtils.realize(new HashMap<>(Map.of("class", type, "name", "tea")), Object.class);
    }
  }

  static final class DubboBean extends Text {
    DubboBean() {
      super("TYPE");
    }

    @Override
    Object read(String type) {
      var bean = new org.apache.dubbo.common.beanutil.JavaBeanDescriptor(type, org.apache.dubbo.common.beanutil.JavaBeanDescriptor.TYPE_BEAN);
      bean.setProperty("name", "tea");
      return org.apache.dubbo.common.beanutil.JavaBeanSerializeUtil.deserialize(bean);
    }
  }

  static final class Castor extends Text {
    Castor() {
      super("<order xsi:type=\"java:TYPE\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"><name>tea</name></order>");
    }

    @Override
    Object read(String text) throws Exception {
      return new org.exolab.castor.xml.Unmarshaller(example.Order.class).unmarshal(new StringReader(text));
    }
  }

  static final class JsonOfCedar extends Text {
    JsonOfCedar() {
      super("{\"@type\": \"TYPE\", \"name\": \"tea\"}");
    }

    @Override
    Object read(String text) {
      return JsonIo.toJava(text, null).asClass(Object.class);
    }
  }

  static final class YamlBeans extends Text {
    YamlBeans() {
      super("!TYPE\nname: tea\n");
    }

    @Override
    Object read(String text) throws Exception {
      return new com.esotericsoftware.yamlbeans.YamlReader(text).read();
    }
  }

  static final class JBoss implements Format {
    private final org.jboss.marshalling.MarshallerFactory river = Marshalling.getProvidedMarshallerFactory("river");

    @Override
    public byte[] write(Object object) throws IOException {
      var bytes = new ByteArrayOutputStream();
      var out = river.createMarshaller(new MarshallingConfiguration());
      out.start(Marshalling.createByteOutput(bytes));
      out.writeObject(object);
      out.finish();
      return bytes.toByteArray();
    }

    @Override
    public Object read(byte[] data) throws Exception {
      var in = river.createUnmarshaller(new MarshallingConfiguration());
      in.start(Marshalling.createByteInput(new ByteArrayInputStream(data)));
      return in.readObject();
    }
  }

  static final class Fory implements Format {
    private final org.apache.fory.Fory fory = org.apache.fory.Fory.builder().requireClassRegistration(false).withCodegen(false).build();

    @Override
    public byte[] write(Object object) {
      return fory.serialize(object);
    }

    @Override
    public Object read(byte[] data) {
      return fory.deserialize(data);
    }
  }

  static final class Protostuff implements Format {
    /** The type of a field is written when the class does not say it. */
    public static final class Box {
      Object content;
    }

    private final io.protostuff.Schema<Box> schema = io.protostuff.runtime.RuntimeSchema.getSchema(Box.class);

    @Override
    public byte[] write(Object object) {
      var box = new Box();
      box.content = object;
      return io.protostuff.ProtostuffIOUtil.toByteArray(box, schema, io.protostuff.LinkedBuffer.allocate(256));
    }

    @Override
    public Object read(byte[] data) {
      var box = new Box();
      io.protostuff.ProtostuffIOUtil.mergeFrom(data, box, schema);
      return box.content;
    }
  }

  static final class Genson extends Text {
    Genson() {
      super("{\"@class\": \"TYPE\", \"name\": \"tea\"}");
    }

    @Override
    Object read(String text) {
      return new com.owlike.genson.GensonBuilder().useClassMetadata(true).create().deserialize(text, Object.class);
    }
  }

  static final class Jackson extends Text {
    Jackson() {
      super("[\"TYPE\", {\"name\": \"tea\"}]");
    }

    @Override
    Object read(String text) throws IOException {
      return new com.fasterxml.jackson.databind.ObjectMapper()
          .activateDefaultTyping(com.fasterxml.jackson.databind.jsontype.impl.LaissezFaireSubTypeValidator.instance).readValue(text, Object.class);
    }
  }

  static final class XStream extends Text {
    XStream() {
      super("<TYPE><name>tea</name></TYPE>");
    }

    @Override
    Object read(String text) {
      var stream = new com.thoughtworks.xstream.XStream(new com.thoughtworks.xstream.io.xml.DomDriver());
      stream.addPermission(com.thoughtworks.xstream.security.AnyTypePermission.ANY);
      return stream.fromXML(text);
    }
  }

  static final class SnakeYaml extends Text {
    SnakeYaml() {
      super("!!TYPE\nname: tea\n");
    }

    @Override
    Object read(String text) {
      return new org.yaml.snakeyaml.Yaml(new org.yaml.snakeyaml.constructor.Constructor(trusting())).load(text);
    }

    static org.yaml.snakeyaml.LoaderOptions trusting() {
      var options = new org.yaml.snakeyaml.LoaderOptions();
      options.setTagInspector(tag -> true);
      return options;
    }
  }

  /** A program with several class loaders tells it which one to ask. */
  static final class SnakeYamlOfALoader extends Text {
    SnakeYamlOfALoader() {
      super("!!TYPE\nname: tea\n");
    }

    @Override
    Object read(String text) {
      return new org.yaml.snakeyaml.Yaml(new org.yaml.snakeyaml.constructor.CustomClassLoaderConstructor(getClass().getClassLoader(), SnakeYaml.trusting())).load(text);
    }
  }

  static final class Fastjson extends Text {
    Fastjson() {
      super("{\"@type\": \"TYPE\", \"name\": \"tea\"}");
    }

    @Override
    Object read(String text) {
      return com.alibaba.fastjson.JSON.parseObject(text, Object.class, com.alibaba.fastjson.parser.Feature.SupportAutoType);
    }
  }
}

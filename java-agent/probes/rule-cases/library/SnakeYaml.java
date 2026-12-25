import org.yaml.snakeyaml.Yaml;

public final class SnakeYaml implements Library {
  @Override public String run(String text) {
    return "read " + new Yaml().load(text);
  }
}

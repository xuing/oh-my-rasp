import com.alibaba.fastjson.JSON;

public final class Fastjson implements Library {
  @Override public String run(String text) {
    return "read " + JSON.parse(text);
  }
}

// Reads one JSON number text per line and prints "<text>\t<what the Java agent holds for it>":
// SimpleJson.readNumber parses text with a '.', 'e' or 'E' as a double and any other as a long, promotes both
// to double (the ternary in readNumber), and the agent's stringListField takes String.valueOf of the result.
import java.io.*;

public class NumberReadings {
  public static void main(String[] args) throws IOException {
    BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
    for (String line; (line = in.readLine()) != null; ) {
      boolean decimal = line.contains(".") || line.contains("e") || line.contains("E");
      String shown;
      try {
        double value = decimal ? Double.parseDouble(line) : Long.parseLong(line);
        shown = String.valueOf(value);
      } catch (NumberFormatException e) {
        shown = "NumberFormatException";
      }
      System.out.println(line + "\t" + shown);
    }
  }
}

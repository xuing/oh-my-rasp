package example.crypto.engines;

/** A cipher that uses the variables of its arguments to count, as many do. */
public final class SM2Engine {
  public byte[] processBlock(byte[] sealed, int from, int count) {
    var open = new byte[count];
    for (int i = 0; count > 0; count--) open[i++] = (byte) (sealed[from++] ^ 1);
    return open;
  }
}

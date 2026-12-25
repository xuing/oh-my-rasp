package server;

import javax.servlet.ServletOutputStream;
import javax.servlet.WriteListener;

/** What a server gives a program to write its answer into. The agent knows it by its name, which it has in Jetty. */
public final class HttpOutput extends ServletOutputStream {
  @Override public void write(int letter) { }
  @Override public void write(byte[] bytes, int from, int count) { }
  @Override public boolean isReady() { return true; }
  @Override public void setWriteListener(WriteListener listener) { }
}

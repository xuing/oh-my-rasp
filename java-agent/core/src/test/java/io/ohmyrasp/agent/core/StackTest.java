package io.ohmyrasp.agent.core;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** The code on the stack holds the names of the methods that it calls, unless something else told it which. */
class StackTest {

  /** Java does that when a class is used for the first time, and no code can name it. */
  @Test
  void whatAClassDoesWhileItIsLoadedIsNobodysChoice() {
    var library = new Frame("java.lang.System", "loadLibrary", Frame.Kind.PLATFORM);
    var initializer = new Frame("java.net.InetAddress", "<clinit>", Frame.Kind.PLATFORM);
    var program = new Frame("shop.Mail", "send", Frame.Kind.PROGRAM);
    var seen = new Observation.Known(new Load("/usr/lib/jvm/lib/libnet.so", true), List.of(library, initializer, program), Set.of(Observation.Known.call(initializer, program)), null,
        null, List.of(), List.of());
    assertEquals(Action.ALLOW, Judge.judge(seen).action());
  }
}

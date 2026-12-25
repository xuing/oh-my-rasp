package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Address;
import io.ohmyrasp.agent.core.Index;
import io.ohmyrasp.agent.core.Request;
import java.lang.ref.SoftReference;
import java.util.List;
import java.util.Map;

/**
 * What somebody outside sent to this program, each fact worked out when somebody asks for it. What was taken apart can be
 * larger than the message, so it goes when memory is short.
 */
abstract class Sent implements Request {
  /** What a program was sent is kept up to a limit. A text of this length that turns up again was sent. */
  private static final int LONG = 1024;
  private static final SoftReference<Index> NOTHING = new SoftReference<>(null);

  private volatile SoftReference<Index> index = NOTHING;
  private volatile int changes;

  /** Takes the message apart, as far as it has come in. */
  abstract List<Input> read();

  @Override
  public final List<Input> inputs() {
    return index().inputs();
  }

  @Override
  public final Index index() {
    Index known = index.get();
    if (known != null) return known;
    // The program may have to answer questions for this. No lock of ours may be held meanwhile, because it has its own.
    int before = changes;
    known = new Index(read());
    synchronized (this) {
      if (before == changes) index = new SoftReference<>(known);
    }
    return known;
  }

  /** More came in. */
  final synchronized void changed() {
    changes++;
    index = NOTHING;
  }

  /** Whether the client sent {@code text}, alone or inside something longer. */
  final boolean brought(String text) {
    if (index().holds(text)) return true;
    if (text.length() >= LONG) for (Input input : inputs()) if (input.text().length() >= LONG && text.contains(input.text())) return true;
    return false;
  }

  /** Whether the client named the server {@code host}, other than as the one it is talking to. */
  final boolean named(String host) {
    for (Input input : inputs()) if (!input.isReturnAddress() && input.text().contains("://" + host)) return true;
    return false;
  }

  /** Whether somebody at {@code address}, or somebody for whom that one asks, is outside this private network. */
  static boolean isDistant(String address, Map<String, String> headers) {
    if (!isNear(address)) return true;
    // A server in front of this one says for whom it asks.
    for (String name : List.of("x-forwarded-for", "x-real-ip", "forwarded")) {
      for (String each : headers.getOrDefault(name, "").split("[,;]")) {
        String client = each.trim();
        if (client.regionMatches(true, 0, "for=", 0, 4)) client = client.substring(4);
        else if (client.indexOf('=') >= 0) continue;
        client = client.replace("\"", "");
        if (!client.startsWith("[") && client.indexOf(':') == client.lastIndexOf(':') && client.indexOf(':') > 0) {
          client = client.substring(0, client.indexOf(':'));
        }
        if (!client.isEmpty() && !isNear(client)) return true;
      }
    }
    return false;
  }

  private static boolean isNear(String address) {
    return address != null && (Address.isInside(address) || Address.isPrivate(address));
  }
}

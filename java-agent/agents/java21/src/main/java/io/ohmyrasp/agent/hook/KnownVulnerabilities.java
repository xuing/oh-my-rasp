package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.model.RequestContext;
import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Published vulnerabilities of single products that nothing but the request shows: a page that forgets to ask for a login, a user
 * whom the product brings along, a name of a field that reaches too far. The program then does what it was written to do.
 *
 * <p>A line belongs here only when no ordinary request ever looks like that, in the corrected version of the product either. When
 * another product may be asked for the same, the line says which classes only this product has. What can be told from an operation
 * belongs into the judgement, where it holds for every product.
 */
public final class KnownVulnerabilities {
  /**
   * The vulnerabilities, the product, and what the request has. Each of that is a place and all that stands there, in upper or lower
   * case. {@link #at} says which places there are. Only {@code .*} may take in as much as it finds, because a client can repeat
   * whatever stands behind it.
   */
  private static final String TABLE = """
      CVE-2023-42793 | TeamCity | page /app/rest/.+/RPC2
      CVE-2023-22518 | Confluence | page /json/setup-restore[-a-z]*\\.action
      CVE-2023-22515 | Confluence | name bootstrapStatusProvider\\..+
      CVE-2022-26138 | Questions for Confluence | login disabledsystemuser:disabled1system1user6708
      CVE-2019-11580 | Crowd | page /admin/uploadplugin\\.action & method POST
      CVE-2022-43939 | Pentaho | runs org/pentaho/ & page /api/(?!repos/).+/require(-js)?(-cfg)?.js
      CVE-2021-31602 | Pentaho | runs org/pentaho/ & page /api/.+ & query .*require(-js)?(-cfg)?.js
      CVE-2023-29298 | ColdFusion | address .*//cfide/(?!scripts/).*
      CVE-2013-0625, CVE-2013-0632 | ColdFusion | page /cfide/adminapi/.+\\.cfc & parameter:rdsPasswordAllowed 1|true|yes|on & parameter:adminPassword
      CVE-2024-28987 | SolarWinds Web Help Desk | login helpdeskIntegrationUser:dev-C4F8025E7
      CVE-2025-40536 | SolarWinds Web Help Desk | address .*/helpdesk\\.woa/wo/.* & query .*/ajax/.*
      CVE-2006-1547, CVE-2016-1181, CVE-2016-1182, CVE-2026-86218 | Struts 1 and N-central | name multipartRequestHandler\\..+
      CVE-2010-0738 | JBoss | address /jmx-console/.+ & query (.*&)?action=.+ & method (?!(GET|POST)$).+
      CVE-2010-1428 | JBoss | address /web-console/.+ & method (?!(GET|HEAD|OPTIONS|POST)$).+
      CVE-2026-129243 | GeoServer | page /(.+/)?(ows|wfs|wms|wcs|wps|wmts|csw) & parameter:service .*/.*
      CVE-2026-81578 | PaperCut | runs biz/papercut/ & page /app & parameter:service direct/\\d+/(Home|Error|Exception|SetupCompleted|StaleLink|StaleSession)/[A-Z]\\w*/.*
      CVE-2021-44077 | ServiceDesk Plus | page /RestAPI/ImportTechnicians & file .+\\.(exe|msi|dll|bat|cmd|ps1|vbs|jar)
      CVE-2023-35078, CVE-2023-35082 | Ivanti EPMM | address /mifs/(aad|asfV3)/api/v2/.*
      CVE-2024-45216 | Solr | page .+:/admin/info/key
      CVE-2019-9733 | Artifactory | login access-admin:password & header:x-forwarded-for .*127\\.0\\.0\\.1.*
      CVE-2022-1040 | Sophos Firewall | address /(userportal|webconsole)/controller & parameter:json .*\\\\u0000[^"]{0,64}"\\s{0,8}:.*
      """;

  /**
   * Something that the request has.
   *
   * @param begins the letters with which all of it begins. Those of nearly every value are others, and that is seen in no time
   */
  record Mark(String place, String begins, Pattern says) {
    private static final Pattern LETTERS = Pattern.compile("[\\w/:-]++(?![?*+{])");
    private static final Pattern GROUP = Pattern.compile("\\([^()]*\\)");

    static Mark of(String place, Pattern says) {
      String outside = says.pattern();
      for (String before = ""; !before.equals(outside); ) outside = GROUP.matcher(before = outside).replaceAll("()");
      Matcher letters = LETTERS.matcher(says.pattern());
      return new Mark(place, !outside.contains("|") && letters.lookingAt() ? letters.group() : "", says);
    }

    boolean isIn(Function<String, List<String>> request) {
      for (String value : request.apply(place)) if (value.regionMatches(true, 0, begins, 0, begins.length()) && says.matcher(value).matches()) return true;
      return false;
    }
  }

  record Known(String vulnerability, String product, List<Mark> marks) {
    /** @param request what stands at each place of it */
    boolean isIn(Function<String, List<String>> request) {
      for (Mark mark : marks) if (!mark.isIn(request)) return false;
      return true;
    }
  }

  static final List<Known> ALL = new ArrayList<>();
  /** How the names of the classes begin that only a product has, and those of which there is one here. */
  private static final Set<String> PRODUCTS = new HashSet<>();
  static final List<String> RUNNING = new CopyOnWriteArrayList<>();

  static {
    for (String line : TABLE.split("\n")) {
      String[] cells = line.split(" \\| ");
      var marks = new ArrayList<Mark>();
      for (String mark : cells[2].split(" & ")) {
        String[] words = mark.split(" ", 2);
        if (words[0].equals("runs")) PRODUCTS.add(words[1]);
        marks.add(Mark.of(words[0], Pattern.compile(words.length > 1 ? words[1] : "", Pattern.CASE_INSENSITIVE | Pattern.DOTALL)));
      }
      ALL.add(new Known(cells[0], cells[1], marks));
    }
  }

  private KnownVulnerabilities() {}

  /** The program has a class of this name. */
  public static void defined(String className) {
    for (String product : PRODUCTS) if (className.startsWith(product) && !RUNNING.contains(product)) RUNNING.add(product);
  }

  /** Looks at the request when it comes in, and again whenever the program has read more of it. */
  static void look(RequestScope scope) {
    RequestContext request = scope.context;
    // Many lines ask for the same places.
    var places = new HashMap<String, List<String>>();
    for (Known known : ALL) {
      if (!known.isIn(place -> places.computeIfAbsent(place, each -> at(each, scope))) || !request.isNew(known)) continue;
      // A login may be what shows the attack, and an event has none in it.
      NamedRules.report("known_vulnerability", 95, "The request has what only an attack on " + known.vulnerability + " in " + known.product + " has", NamedRules.addressOf(request),
          "cve", known.vulnerability, "product", known.product);
    }
  }

  /** All that the table looks for, for a test. */
  public static List<Pattern> patterns() {
    return ALL.stream().flatMap(known -> known.marks.stream()).map(Mark::says).collect(Collectors.toList());
  }

  /** What stands at a place of the request. There may be several values, or none. */
  private static List<String> at(String place, RequestScope scope) {
    RequestContext request = scope.context;
    int colon = place.indexOf(':');
    String name = place.substring(colon + 1);
    return switch (colon < 0 ? place : place.substring(0, colon)) {
      case "runs" -> RUNNING;
      // As the program sees it: decoded, without the name of the application and what stands behind a semicolon.
      case "page" -> List.of(scope.page());
      // As the client wrote it, but decoded once.
      case "address" -> List.of(decoded(request.uri()));
      case "query" -> List.of(request.query());
      case "method" -> List.of(request.method());
      case "header" -> List.of(request.headerValue(name));
      case "login" -> NamedRules.logins(request);
      case "name" -> List.copyOf(request.inputParameters().keySet());
      case "parameter" -> parameter(name, request);
      // The name of a file that the client sends.
      case "file" -> parameter("filename", request);
      default -> throw new IllegalArgumentException(place);
    };
  }

  private static List<String> parameter(String name, RequestContext request) {
    var values = new ArrayList<String>();
    for (Map.Entry<String, List<String>> each : request.inputParameters().entrySet()) if (each.getKey().equalsIgnoreCase(name)) values.addAll(each.getValue());
    return values;
  }

  private static String decoded(String address) {
    if (address.indexOf('%') < 0) return address;
    try {
      return URLDecoder.decode(address.replace("+", "%2B"), "UTF-8");
    } catch (IllegalArgumentException | UnsupportedEncodingException wrong) {
      return address;
    }
  }
}

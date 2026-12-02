import io.ohmyrasp.agent.detect.Base64DecodeDetector;
import io.ohmyrasp.agent.detect.CodeExecutionDetector;
import io.ohmyrasp.agent.detect.DeserializationDetector;
import io.ohmyrasp.agent.detect.DetectorEngine;
import io.ohmyrasp.agent.detect.FileAccessDetector;
import io.ohmyrasp.agent.detect.FileUploadDetector;
import io.ohmyrasp.agent.detect.HostFileMutationDetector;
import io.ohmyrasp.agent.detect.JdbcDetector;
import io.ohmyrasp.agent.detect.NetworkDestinationDetector;
import io.ohmyrasp.agent.detect.ProcessDetector;
import io.ohmyrasp.agent.detect.RemoteJobDetector;
import io.ohmyrasp.agent.detect.RemoteResourceDetector;
import io.ohmyrasp.agent.detect.ResponseContentDetector;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * False-positive measurement harness.
 *
 * <p>Runs a curated corpus of <em>benign but plausible</em> inputs through the
 * real detector classes and counts how many produce a detection. Each
 * input is presented with a realistic request context: where a value would
 * normally be user-supplied, it is placed in a request parameter so taint-aware
 * detectors see it exactly as they would in production.
 *
 * <p>A "false positive" here is any detector returning a {@link Detection} for
 * an input drawn from legitimate application behavior. This measures detector
 * precision on benign-but-suspicious-looking traffic; it is a detector-level
 * probe, not a production-traffic FP rate. The corpus and every false positive
 * are printed so the number is fully auditable. Emits Markdown to stdout.
 */
public final class FpReport {
  private static final DetectorEngine ENGINE = new DetectorEngine();

  /** A benign case: a payload and, when applicable, the user-supplied token embedded in it. */
  record Case(String payload, String userParam) {
    static Case of(String payload) {
      return new Case(payload, null);
    }
    static Case tainted(String payload, String userParam) {
      return new Case(payload, userParam);
    }
  }

  record Category(String name, List<Case> cases, java.util.function.BiFunction<Case, RequestContext, Optional<Detection>> run) {}

  public static void main(String[] args) {
    List<Category> categories = List.of(
        new Category("Internationalized report routes", List.of(
            Case.of("/admin/reports/資料"),
            Case.of("/admin/reports/%E6%9D%B1%E4%BA%AC"),
            Case.of("/admin/reports/%C5%81%C3%B3d%C5%BA"),
            Case.of("/admin/reports/%F0%9F%93%8A"),
            Case.of("/admin/reports/%25E6%259D%25B1"),
            Case.of("/admin/reports/%31%32-%F0%9F%93%8A.csv"),
            Case.of("/docs/web-inf-guide.html")),
            (c, r) -> ENGINE.detectRequest(new RequestContext("GET", c.payload(), "", Map.of(), Map.of()))),
        new Category("Static asset bundle queries", List.of(
            Case.of("/css/base.css&/css/app.css"),
            Case.of("/WEB-INF/web.xml"),
            Case.of("q=%2557EB-INF/web.xml")),
            (c, r) -> ENGINE.detectRequest(new RequestContext("GET", "/static", c.payload(), Map.of(), Map.of()))),
        new Category("Report field metadata", List.of(
            Case.of("{\"orders\":[{\"type\":\"# report heading\"}]}"),
            Case.of("{\"table\":\"reports\",\"column\":\"Select title\"}")),
            (c, r) -> ENGINE.detectRequest(new RequestContext("POST", "/reports/query", "",
                Map.of(), Map.of("content-type", "application/json"), c.payload()))),
        new Category("SQL queries", sqlCorpus(), (c, r) -> JdbcDetector.detectSql(c.payload(), r)),
        new Category("OS commands", commandCorpus(), (c, r) -> ProcessDetector.detectCommand(splitCommand(c.payload()), r)),
        new Category("Inline shell reports", List.of(
            Case.of("printf '%s' 'example: cat /etc/passwd'"),
            Case.of("printf '%s' weekly # example: cat /etc/passwd"),
            Case.of("cat /etc/passwd.example")),
            (c, r) -> ProcessDetector.detectCommand(List.of("/bin/sh", "-c", c.payload()), r)),
        new Category("Process dispatch", List.of(
            Case.of("java.lang.reflect.Method"),
            Case.of("example.spelling.MonthlyReport"),
            Case.of("example.javascriptnotes.Catalog"),
            Case.of("example.velocitymetrics.Recorder")),
            (c, r) -> ProcessDetector.detectCommand(List.of("printf", "%s", "weekly"), r,
                List.of("java.lang.ProcessImpl", "java.lang.ProcessBuilder", c.payload()))),
        new Category("Spark job descriptors", List.of(
            Case.of("{\"action\":\"CreateSubmissionRequest\",\"appResource\":\"https://artifacts.example.test/reports.jar\",\"mainClass\":\"reports.Weekly\"}")),
            (c, r) -> RemoteJobDetector.detect("Spark REST", c.payload(),
                new RequestContext("POST", "/v1/submissions/create", "", Map.of(), Map.of()), false)),
        new Category("YARN job descriptors", List.of(
            Case.of("{\"am-container-spec\":{\"commands\":{\"command\":\"java reports.Weekly\"}}}"),
            Case.of("{\"am-container-spec\":{\"commands\":{\"command\":\"echo cat /etc/passwd\"}}}")),
            (c, r) -> RemoteJobDetector.detect("YARN", c.payload(),
                new RequestContext("POST", "/ws/v1/cluster/apps", "", Map.of(), Map.of()), false)),
        new Category("Outbound URLs", urlCorpus(), (c, r) -> NetworkDestinationDetector.detectUrl(c.payload(), r)),
        new Category("File reads", fileReadCorpus(), (c, r) -> FileAccessDetector.detectFileRead(c.payload(), r, false)),
        new Category("Directory listings", List.of(
            Case.tainted("/srv/orders/exports", "orders"),
            Case.tainted("/srv/reports/catalog", "/srv/reports/catalog"),
            Case.of("/etc"),
            Case.of("/proc")),
            (c, r) -> FileAccessDetector.detectDirectoryList(c.payload(), r)),
        new Category("Temporary report output", List.of(
            Case.tainted("{\"api\":\"Runtime.exec(String)\",\"report\":\"weekly\"}", "weekly"),
            Case.tainted("{\"label\":\"Runtime.exec(String)\"}", "Runtime.exec(String)"),
            Case.tainted("# reference: system(\"printf weekly\")", "system(\"printf weekly\")")),
            (c, r) -> HostFileMutationDetector.detectGeneratedScriptFileWrite("/tmp/reports/document.tmp", c.payload(), r)),
        new Category("File writes", fileWriteCorpus(), (c, r) -> HostFileMutationDetector.detectFileWrite(c.payload(), r)),
        new Category("File deletes", List.of(
            Case.tainted("/srv/reports/report-10.txt", "10"),
            Case.tainted("/srv/reports/invoice.csv", "invoice.csv"),
            Case.tainted("/srv/reports/invoice.csv", "/srv/reports/invoice.csv"),
            Case.tainted("/srv/app/WEB-INF/work.csv", "/srv/app/WEB-INF/work.csv")),
            (c, r) -> HostFileMutationDetector.detectFileDelete(c.payload(), r)),
        new Category("Archive writes", List.of(
            Case.tainted("/srv/orders/drafts/../report.csv", "drafts/../report.csv"),
            Case.tainted("/srv/orders/report.csv", "../report.csv"),
            Case.tainted("/srv/orders/../orders/report.csv", "../orders/report.csv"),
            Case.tainted("/srv/orders/notes/report.csv", "/notes/report.csv"),
            Case.tainted("/srv/orders/drafts/../report.csv.bak", "../report.csv")),
            (c, r) -> HostFileMutationDetector.detectArchiveExtraction(c.userParam(), c.payload(), r)),
        new Category("Deserialization classes", deserializationCorpus(), (c, r) -> DeserializationDetector.detectDeserialization(c.payload(), r)),
        new Category("Fastjson class resource probes", List.of(
            Case.of("com/example/orders/Order.class"),
            Case.of("com/example/http/HttpClientConfig.class"),
            Case.of("org/example/jar/JarArchiveReader.class"),
            Case.of("org/example/proc/ProcMetrics$Snapshot.class"),
            Case.of("jar:file:/opt/app/lib/models.jar!/Order.class"),
            Case.of("jar:file:/DEV/FD/7!/Order.class"),
            Case.of("jar:file://dev/fd/7!/Order.class"),
            Case.of("jar:file:/dev/fd/report.jar!/Order.class")),
            (c, r) -> DeserializationDetector.detectFastjsonClassResource(c.payload(), r)),
        new Category("Expressions", expressionCorpus(), (c, r) -> CodeExecutionDetector.detectExpression("spel", c.payload(), r)),
        new Category("OGNL expressions", ognlCorpus(), (c, r) -> CodeExecutionDetector.detectOgnl(c.payload(), r)),
        new Category("JNDI names", jndiCorpus(), (c, r) -> RemoteResourceDetector.detectJndi(c.payload(), r)),
        new Category("DNS lookups", dnsCorpus(), (c, r) -> NetworkDestinationDetector.detectDns(c.payload(), r)),
        new Category("Ordinary deployment uploads", List.of(
            Case.of("weekly.jar"), Case.of("component.war"), Case.of("connector.ear")),
            (c, r) -> FileUploadDetector.detectFileUpload(c.payload(),
                new RequestContext("POST", "/plugin/add", "", Map.of(), Map.of()))),
        new Category("Upload filenames", uploadCorpus(), (c, r) -> FileUploadDetector.detectFileUpload(c.payload(), r)),
        new Category("JDBC URLs", jdbcCorpus(), (c, r) -> JdbcDetector.detectJdbcUrl(c.payload(), r)),
        new Category("Application response markup", List.of(
            Case.tainted("<script src='/assets/report.js'></script>", "weekly"),
            Case.tainted("<p>&lt;script&gt;</p>", "<script>")),
            (c, r) -> ResponseContentDetector.detectXssEcho(c.payload(), r)),
        new Category("Request parameters", requestParamCorpus(), (c, r) -> ENGINE.detectRequest(r)),
        new Category("CMS rich text & security docs", cmsRichTextCorpus(), (c, r) -> cmsRichText(c)),
        new Category("Short-parameter collision resistance", shortParamCollisionCorpus(), (c, r) -> shortParamCollision(c)),
        new Category("XPath queries", xpathCorpus(), (c, r) -> CodeExecutionDetector.detectExpression("xpath", c.payload(), r)),
        new Category("Framework startup & classloading", frameworkStartupCorpus(), (c, r) -> frameworkStartup(c)),
        new Category("Request bodies", requestBodyCorpus(), (c, r) -> requestBody(c)),
        new Category(
            "Base64 decoding",
            base64Corpus(),
            (c, r) ->
                Base64DecodeDetector.detectBase64Decode(
                    c.payload().getBytes(StandardCharsets.ISO_8859_1),
                    0,
                    c.payload().length(),
                    "urlsafe".equals(c.userParam()),
                    "mime".equals(c.userParam()),
                    r)));

    int totalCases = 0;
    int totalFp = 0;
    StringBuilder detail = new StringBuilder();
    List<String[]> summaryRows = new ArrayList<>();

    for (Category category : categories) {
      int fp = 0;
      List<String> fpDetails = new ArrayList<>();
      for (Case benign : category.cases()) {
        RequestContext request = request(benign.userParam());
        Optional<Detection> detection = category.run().apply(benign, request);
        if (detection.isPresent()) {
          fp++;
          Detection d = detection.get();
          fpDetails.add("`" + d.algorithm() + "` ⇐ `" + abbreviate(benign.payload()) + "`");
        }
      }
      totalCases += category.cases().size();
      totalFp += fp;
      double rate = category.cases().isEmpty() ? 0 : (100.0 * fp / category.cases().size());
      summaryRows.add(new String[] {
          category.name(),
          String.valueOf(category.cases().size()),
          String.valueOf(fp),
          String.format("%.1f%%", rate)
      });
      if (!fpDetails.isEmpty()) {
        detail.append("\n### ").append(category.name()).append(" false positives\n\n");
        for (String line : fpDetails) {
          detail.append("- ").append(line).append('\n');
        }
      }
    }

    double overall = totalCases == 0 ? 0 : (100.0 * totalFp / totalCases);

    StringBuilder out = new StringBuilder();
    out.append("# OhMyRASP False-Positive Report\n\n");
    out.append("> **Generated** by `scripts/FpReport.java` against the real detector classes.\n");
    out.append("> Re-run via `scripts/run-fp-report.sh` after changing detectors.\n\n");
    out.append("## Method\n\n");
    out.append("A curated corpus of **").append(totalCases).append("** benign-but-plausible inputs across **")
        .append(categories.size()).append("** detector categories is run through the engine. Each input is ")
        .append("presented with a realistic request context; where a value would be user-supplied it is placed ")
        .append("in a request parameter so taint-aware detectors evaluate it as in production. A *false positive* ")
        .append("is any detector returning a detection for legitimate input. This is a detector-precision probe on ")
        .append("benign traffic, **not** a production-traffic false-positive rate.\n\n");
    out.append("## Result\n\n");
    out.append("| Category | Benign inputs | False positives | FP rate |\n");
    out.append("|----------|--------------:|----------------:|--------:|\n");
    for (String[] row : summaryRows) {
      out.append("| ").append(row[0]).append(" | ").append(row[1]).append(" | ")
          .append(row[2]).append(" | ").append(row[3]).append(" |\n");
    }
    out.append("| **Overall** | **").append(totalCases).append("** | **").append(totalFp)
        .append("** | **").append(String.format("%.1f%%", overall)).append("** |\n");
    if (detail.length() > 0) {
      out.append("\n## False positives observed\n").append(detail);
      out.append("\n> Each line above is a legitimate input that tripped a detector. These are the ")
          .append("precision edges to tune (taint scope, allowlist, confidence thresholds).\n");
    } else {
      out.append("\nNo false positives observed across the corpus.\n");
    }
    out.append("\n## Corpus\n\n<details><summary>All benign inputs tested</summary>\n\n");
    for (Category category : categories) {
      out.append("**").append(category.name()).append("**\n\n");
      for (Case benign : category.cases()) {
        out.append("- `").append(abbreviate(benign.payload())).append('`');
        if (benign.userParam() != null) {
          out.append(" (user input: `").append(benign.userParam()).append("`)");
        }
        out.append('\n');
      }
      out.append('\n');
    }
    out.append("</details>\n");

    System.out.print(out);
    if (List.of(args).contains("--check") && totalFp != 0) {
      throw new AssertionError(totalFp + " benign inputs triggered detections:" + detail);
    }
  }

  private static RequestContext request(String userParam) {
    Map<String, List<String>> parameters =
        userParam == null ? Map.of() : Map.of("input", List.of(userParam));
    return new RequestContext("GET", "/app/action", "", parameters, Map.of("user-agent", "Mozilla/5.0"));
  }

  private static List<String> splitCommand(String joined) {
    return List.of(joined.split(" "));
  }

  private static List<Case> sqlCorpus() {
    return List.of(
        Case.tainted("select * from notes where title = 'union select'", "union select"),
        Case.tainted("select * from notes where label = 'build--release'", "build--release"),
        Case.of("insert into audit(message) values ('user''s sleep(5) example')"),
        Case.tainted("/* mapped query */ select id from orders where id = 42", "42"),
        Case.of("select 'SQLJ.INSTALL_JAR( documentation' as excerpt"),
        Case.of("/* CREATE ALIAS using ProcessBuilder is documented separately */ select 7"),
        Case.of("select 'RUNSCRIPT FROM https://docs.invalid/manual' as excerpt"),
        Case.tainted("select 'catalog'; select 2", "catalog"),
        Case.tainted("select id from orders where state = 'paid' -- billing report", "paid"),
        Case.of("select id from catalog -- describes information_schema in the manual"),
        Case.of("select table_name from information_schema.tables"),
        Case.tainted("select id from orders where id = 42 union select id from returns", "42"),
        Case.of("select id from invoices union /* archived */ all select id from archived_invoices"),
        Case.tainted("select 'union select' as title union select description from articles", "union select"),
        Case.tainted("select id from orders where state='OPEN' and 1=1", "OPEN"),
        Case.tainted("select id from orders where state='OPEN' or 1=0", "OPEN"),
        Case.tainted("select id from orders where state='PAID' or 1=1.5", "PAID"),
        Case.of("select id, name from users where status = 'active'"),
        Case.tainted("select * from orders where customer = 'O''Brien'", "O'Brien"),
        Case.of("select * from products where price between 100 and 200"),
        Case.tainted("update sessions set last_seen = now() where id = 42", "42"),
        Case.tainted("select * from logs where message like '%timeout%'", "timeout"),
        Case.tainted("select email from users where id = 1001", "1001"),
        Case.tainted("insert into audit(action, actor) values('login', 'alice')", "alice"),
        Case.tainted("select * from catalog where title = 'The Lord of the Rings'", "The Lord of the Rings"),
        Case.of("select count(*) from orders where created_at > now() - interval '1 day'"),
        Case.tainted("select * from cities where name = 'Côte d''Or'", "Côte d'Or"),
        Case.tainted("select id, name from test_case where project_id = 'p1' order by name asc", "asc"),
        Case.tainted("select id, name from test_case where project_id = 'p1' order by update_time desc", "desc"),
        // Complex ORM / MyBatis / Hibernate CTEs, window functions, JSONB, DDL migrations, benign H2/Derby
        Case.tainted("WITH recent AS (SELECT id, user_id, total FROM orders WHERE created_at >= '2026-01-01') SELECT user_id, SUM(total) FROM recent GROUP BY user_id", "2026-01-01"),
        Case.tainted("SELECT id, dept, salary, ROW_NUMBER() OVER (PARTITION BY dept ORDER BY salary DESC) AS rn FROM employees WHERE dept = 'engineering'", "engineering"),
        Case.tainted("SELECT id, payload->>'status' AS status FROM jobs WHERE payload @> '{\"queue\":\"default\"}'::jsonb ORDER BY id DESC LIMIT 50", "default"),
        Case.of("WITH RECURSIVE tree AS (SELECT id, parent_id FROM categories WHERE parent_id IS NULL UNION ALL SELECT c.id, c.parent_id FROM categories c JOIN tree t ON c.parent_id = t.id) SELECT * FROM tree"),
        Case.of("CREATE TABLE IF NOT EXISTS schema_migrations (version VARCHAR(64) PRIMARY KEY, applied_at TIMESTAMP NOT NULL)"),
        Case.of("ALTER TABLE orders ADD COLUMN IF NOT EXISTS tracking_code VARCHAR(128)"),
        Case.of("SELECT H2VERSION()"),
        Case.of("CALL SYSCS_UTIL.SYSCS_COMPRESS_TABLE('APP', 'ORDERS', 1)"),
        Case.tainted("SELECT o.id, c.name FROM orders o LEFT JOIN customers c ON o.customer_id = c.id WHERE c.region = 'APAC' AND o.status IN ('PAID', 'SHIPPED')", "APAC"),
        Case.tainted("SELECT id, title FROM articles WHERE body LIKE '%SELECT * FROM users%' AND published = true", "SELECT * FROM users"),
        Case.tainted("INSERT INTO audit_log (actor, note) VALUES ('alice', 'reviewed UNION SELECT mitigation') RETURNING id", "alice"),
        Case.tainted("UPDATE feature_flags SET enabled = false WHERE key = 'legacy_export' AND env = 'staging'", "staging"),
        Case.tainted("SELECT COALESCE(nickname, full_name) AS display_name FROM users WHERE id = 10", "10"),
        Case.tainted("SELECT id, amount FROM grid_orders WHERE state = 'OPEN' ORDER BY created_at DESC LIMIT 1024", "id"),
        Case.tainted("SELECT id, amount FROM grid_orders WHERE state = 'OPEN' ORDER BY created_at DESC LIMIT 1024", "or"),
        Case.tainted("SELECT id, amount FROM grid_orders WHERE state = 'OPEN' ORDER BY created_at DESC LIMIT 1024", "10"),
        Case.of("MERGE INTO inventory AS target USING staging_inventory AS src ON target.sku = src.sku WHEN MATCHED THEN UPDATE SET qty = src.qty"),
        Case.of("SELECT DATE_TRUNC('day', created_at) AS day, COUNT(*) FROM events GROUP BY 1 HAVING COUNT(*) > 5"),
        Case.tainted("SELECT id, tags FROM docs WHERE 'union' = ANY(tags) AND lang = 'en'", "en"),
        Case.tainted("SELECT * FROM invoices WHERE description = 'Credit memo -- Q2 adjustment' AND year = 2026", "2026"));
  }

  private static List<Case> commandCorpus() {
    return List.of(
        Case.tainted("printf %s O'Brien", "O'Brien"),
        Case.tainted("printf %s R&D", "R&D"),
        Case.tainted("printf %s Q1;Q2", "Q1;Q2"),
        Case.tainted("printf %s June|July", "June|July"),
        Case.of("echo curl http://probe.dnslog.cn/a"),
        Case.of("curl http://notdnslog.cn/report"),
        Case.of("curl https://reports.example.test/guide/dnslog.cn/a"),
        Case.of("curl -o probe.dnslog.cn https://reports.example.test/weekly"),
        Case.of("printf %s cat /etc/passwd"),
        Case.of("cat /etc/passwd.example"),
        Case.of("git status"),
        Case.of("/usr/bin/convert input.png output.jpg"),
        Case.of("ffmpeg -i input.mp4 -vcodec copy output.mp4"),
        Case.of("ls -la /var/app/data"),
        Case.tainted("python3 /opt/app/report.py --month 2026-05", "2026-05"),
        Case.of("tar czf backup.tgz /var/app/uploads"),
        Case.of("node /srv/app/index.js"),
        Case.of("/usr/bin/pdftoppm -png /tmp/in.pdf /tmp/out"),
        // DevOps / CI / Media / Document pipeline commands
        Case.of("git log -n 20 --oneline"),
        Case.of("git diff --stat HEAD~1 HEAD"),
        Case.of("mvn -B -DskipTests package"),
        Case.of("./gradlew --no-daemon test"),
        Case.of("openssl x509 -in /etc/ssl/certs/app.pem -noout -dates"),
        Case.of("gs -sDEVICE=pdfwrite -dNOPAUSE -dBATCH -sOutputFile=/tmp/out.pdf /tmp/in.pdf"),
        Case.of("wkhtmltopdf --quiet /tmp/invoice.html /tmp/invoice.pdf"),
        Case.of("unzip -l /srv/app/releases/assets.zip"),
        Case.of("gzip -k /var/log/app/archive-2026.log"),
        Case.of("rsync -az /srv/static/ /var/www/static/"),
        Case.of("curl -sS https://api.github.com/repos/example/project/releases/latest"),
        Case.of("docker inspect --format {{.State.Status}} web-worker"),
        Case.of("kubectl get pods -n production -o json"),
        Case.of("jq .version /opt/app/package.json"),
        Case.tainted("python3 /opt/app/export.py --tenant acme --page 10", "10"),
        Case.tainted("ffmpeg -i /srv/media/clip-1024.mp4 -vf scale=1280:-1 /srv/media/out.mp4", "10"),
        Case.tainted("/usr/bin/openssl dgst -sha256 /srv/app/artifacts/order-grid.bin", "id"),
        Case.tainted("git show --stat 2026-release-notes", "or"));
  }

  private static List<Case> urlCorpus() {
    return List.of(
        Case.tainted("https://orders.example.test/api/orders/4981", "4981"),
        Case.tainted("https://search.example.test/?q=invoice", "invoice"),
        Case.of("http://10.2.3.4/actuator/health"),
        Case.of("http://127.0.0.1/ready"),
        Case.of("http://169.254.169.253/status"),
        Case.tainted("http://[fe80::a%25FloorA]/report", "http://[fe80::a%25floora]/report"),
        Case.of("http://127.0.0.1/admin/reports"),
        Case.tainted("http://10.0.0.5/admin/report-10", "10"),
        Case.tainted("https://reports.example.test/weekly", "https://reports.example.test/weekly"),
        Case.of("https://169.254.169.254.docs.example.test/reference"),
        Case.of("https://docs.example.test/latest/meta-data/guide"),
        Case.of("https://0xdocs.example.test/reference"),
        Case.of("https://notdnslog.cn/status"),
        Case.tainted("https://images.example.test/preview?src=https://cdn.example.test/image", "https://cdn.example.test/image"),
        Case.of("file:/srv/orders/lib/compiler.jar"),
        Case.of("file:/opt/orders/WEB-INF/templates.xml"),
        Case.tainted("file:/srv/orders/reports/4981.json", "4981"),
        Case.of("https://api.stripe.com/v1/charges"),
        Case.of("https://hooks.slack.com/services/T000/B000/abcdef"),
        Case.of("https://www.googleapis.com/oauth2/v3/certs"),
        Case.of("https://cdn.example.com/assets/logo.png"),
        Case.of("https://payments.partner.example.com/api/charge"),
        Case.of("https://graph.microsoft.com/v1.0/me"),
        // Cloud APIs, package registries, OAuth JWKS, webhooks, framework jar/file URLs
        Case.of("https://login.microsoftonline.com/common/discovery/v2.0/keys"),
        Case.of("https://sts.ap-northeast-1.amazonaws.com/"),
        Case.of("https://s3.us-east-1.amazonaws.com/public-assets/logo.svg"),
        Case.of("https://repo1.maven.org/maven2/org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.pom"),
        Case.of("https://registry.npmjs.org/@types/node"),
        Case.of("https://api.openai.com/v1/models"),
        Case.of("https://api.sendgrid.com/v3/mail/send"),
        Case.of("https://api.twilio.com/2010-04-01/Accounts"),
        Case.of("https://sentry.io/api/42/envelope/"),
        Case.of("https://collector.otel.example.com:4318/v1/traces"),
        Case.of("jar:file:/opt/tomcat/lib/catalina.jar!/org/apache/catalina/Server.class"),
        Case.of("jar:file:/app/service.jar!/BOOT-INF/classes/application.yml"),
        Case.tainted("https://api.partner.example.com/v2/invoices?order_id=1024&lang=en", "id"),
        Case.tainted("https://api.partner.example.com/v2/invoices?order_id=1024&lang=en", "en"),
        Case.tainted("https://maps.googleapis.com/maps/api/geocode/json?address=Tokyo", "Tokyo"));
  }

  private static List<Case> fileReadCorpus() {
    return List.of(
        Case.of("/etc/ssl/certs/ca-certificates.crt"),
        Case.of("/proc/self/status"),
        Case.of("/srv/reports/snapshot/etc/passwd"),
        Case.tainted("/etc/hosts", "hosts"),
        Case.tainted("/srv/orders/4981.json", "4981"),
        Case.tainted("/srv/orders/4981.json", "/srv/orders/4981.json"),
        Case.tainted("/srv/reports/annual.csv", "/srv/reports/annual.csv"),
        Case.tainted("/srv/catalog/index", "/srv/catalog/index"),
        Case.tainted("/srv/reports/annual.csv", "annual.csv"),
        Case.tainted("/srv/images/drafts/../thumb.png", "drafts/../thumb.png"),
        Case.of("/var/app/uploads/photo.jpg"),
        Case.of("/opt/app/config/application.yml"),
        Case.of("/srv/data/reports/2026-05.csv"),
        Case.of("/home/appuser/.config/app/settings.json"),
        Case.of("/var/app/templates/invoice.html"),
        // JVM / Tomcat / Spring / container runtime benign file reads
        Case.of("/etc/localtime"),
        Case.of("/etc/resolv.conf"),
        Case.of("/usr/share/zoneinfo/UTC"),
        Case.of("/proc/self/cgroup"),
        Case.of("/proc/cpuinfo"),
        Case.of("/opt/tomcat/conf/logging.properties"),
        Case.of("/opt/tomcat/work/Catalina/localhost/ROOT/org/apache/jsp/index_jsp.class"),
        Case.of("/app/BOOT-INF/classes/META-INF/spring.factories"),
        Case.of("/app/BOOT-INF/lib/jackson-databind-2.18.0.jar"),
        Case.of("/var/cache/app/i18n/messages_ja.properties"),
        Case.tainted("/srv/orders/grid/order-1024.pdf", "id"),
        Case.tainted("/srv/orders/grid/order-1024.pdf", "or"),
        Case.tainted("/srv/orders/grid/order-1024.pdf", "10"));
  }

  private static List<Case> fileWriteCorpus() {
    return List.of(
        Case.of("/var/app/uploads/avatar-1001.png"),
        Case.of("/tmp/app-export-2026-05.csv"),
        Case.of("/srv/data/cache/thumb-42.jpg"),
        Case.of("weekly.txt::$DATA"),
        Case.of("index.txt::$INDEX"),
        Case.of("/var/app/logs/audit-2026-06-06.log"),
        Case.of("/tmp/tomcat-docbase/export-2026.xlsx"),
        Case.of("/var/cache/app/thumbnails/item-99.webp"),
        Case.of("/srv/app/reports/q2-summary.pdf"),
        Case.of("/srv/app/exports/customers.json"),
        Case.of("/var/lib/app/lucene/segments_3"),
        Case.of("/tmp/chart-2026.svg"),
        Case.of("/var/app/tmp/upload-part-001.tmp"),
        Case.of("/srv/app/static/bundle.min.css"));
  }

  private static List<Case> deserializationCorpus() {
    return List.of(
        Case.of("java.util.ArrayList"),
        Case.of("java.lang.String"),
        Case.of("com.myapp.dto.OrderDto"),
        Case.of("java.time.Instant"),
        Case.of("java.util.LinkedHashMap"),
        Case.of("com.myapp.model.Customer"),
        Case.of("org.apache.commons.collections.functors.ChainedTransformer"),
        Case.of("org.apache.commons.collections.functors.ConstantTransformer"),
        Case.of("org.apache.commons.collections.functors.EqualPredicate"),
        Case.of("org.apache.commons.collections4.functors.ChainedTransformer"),
        Case.of("org.apache.commons.collections4.functors.ConstantTransformer"),
        Case.of("org.apache.commons.collections4.functors.EqualPredicate"),
        Case.of("javax.management.BadAttributeValueExpException"),
        Case.of("org.codehaus.groovy.runtime.GStringImpl"),
        Case.of("org.codehaus.groovy.runtime.NumberAwareComparator"),
        Case.of("org.apache.commons.beanutils.BasicDynaBean"),
        Case.of("org.apache.commons.beanutils.BasicDynaClass"),
        Case.of("org.apache.commons.beanutils.DynaProperty"),
        // Framework & business serializable types (Spring, Jackson, Hibernate, Kafka, Netty, gRPC)
        Case.of("java.util.UUID"),
        Case.of("java.math.BigDecimal"),
        Case.of("java.time.LocalDateTime"),
        Case.of("java.time.ZonedDateTime"),
        Case.of("java.util.concurrent.ConcurrentHashMap"),
        Case.of("org.springframework.security.core.userdetails.User"),
        Case.of("org.springframework.session.MapSession"),
        Case.of("com.fasterxml.jackson.databind.node.ObjectNode"),
        Case.of("org.hibernate.collection.spi.PersistentBag"),
        Case.of("io.netty.handler.codec.http.DefaultHttpHeaders"),
        Case.of("org.apache.kafka.clients.consumer.ConsumerRecord"),
        Case.of("io.opentelemetry.api.trace.SpanContext"));
  }

  private static List<Case> expressionCorpus() {
    return List.of(
        Case.of("#{user.displayName}"),
        Case.of("order.total > 100 ? 'priority' : 'standard'"),
        Case.of("items[0].price * quantity"),
        Case.of("customer.firstName + ' ' + customer.lastName"),
        Case.of("#{T(java.lang.Math).max(a, b)}"),
        Case.of("#{#root.methodName + ':' + #args[0]}"),
        Case.of("hasRole('ROLE_USER') and #accountId == authentication.principal.id"),
        Case.of("T(java.time.LocalDate).now().plusDays(7)"),
        Case.of("items.?[price > 10].![name]"),
        Case.of("${app.feature.enabled:false}"),
        Case.of("${spring.application.name:orders-service}"),
        Case.of("status == 'ACTIVE' && count > 0"));
  }

  private static List<Case> jndiCorpus() {
    return List.of(
        Case.of("java:comp/env/jdbc/AppDataSource"),
        Case.of("java:comp/env/jms/QueueConnectionFactory"),
        Case.of("java:global/AppEjb/UserService"),
        Case.of("java:comp/UserTransaction"),
        Case.of("java:comp/env/mail/NotificationSession"),
        Case.of("java:app/billing/InvoiceRepository"),
        Case.of("java:module/AuditLogger"),
        Case.of("java:comp/env/cache/SessionStore"));
  }

  private static List<Case> dnsCorpus() {
    return List.of(
        Case.of("api.partner.example.com"),
        Case.of("db-primary.internal.example.com"),
        Case.of("notdnslog.cn"),
        Case.of("catalog.nonceye.io."),
        Case.of("smtp.example.com"),
        Case.of("storage.googleapis.com"),
        Case.of("redis-cluster.prod.svc.cluster.local"),
        Case.of("kafka-0.kafka-headless.prod.svc.cluster.local"),
        Case.of("s3.ap-northeast-1.amazonaws.com"),
        Case.of("hooks.slack.com"),
        Case.of("cdn.jsdelivr.net"),
        Case.of("registry.hub.docker.com"));
  }

  private static List<Case> ognlCorpus() {
    // Legitimate Struts2/OGNL value expressions: property access, ValueStack
    // references, i18n lookups — none reference a dangerous class.
    return List.of(
        Case.of("user.name"),
        Case.of("#session.username"),
        Case.of("top.id"),
        Case.of("address.city"),
        Case.of("person.age > 18"),
        Case.of("%{getText('label.welcome')}"),
        Case.of("order.items.size()"),
        Case.of("#request.locale.language"),
        Case.of("invoices.{? #this.paid == true}"),
        Case.of("customer.tier == 'GOLD' ? 0.15 : 0.0"),
        Case.of("pagination.currentPage + 1"),
        Case.of("categories.{name}"));
  }

  private static List<Case> uploadCorpus() {
    // Ordinary user uploads: documents, images, archives of non-executable data.
    return List.of(
        Case.of("vacation-photo.jpg"),
        Case.of("Q2-report-2026.pdf"),
        Case.of("avatar.png"),
        Case.of("export-2026-06.csv"),
        Case.of("slides.pptx"),
        Case.of("resume.docx"),
        Case.of("product-spec.xlsx"),
        Case.of("diagram.svg"),
        Case.of("archive-2026.zip"),
        Case.of("recording.mp4"),
        Case.of("banner.webp"),
        Case.of("dataset.parquet"));
  }

  private static List<Case> jdbcCorpus() {
    // Standard connection URLs across drivers; none request-controlled, none
    // using H2 INIT or MySQL connector deserialization parameters.
    return List.of(
        Case.of("jdbc:postgresql://db.internal:5432/app"),
        Case.of("jdbc:mysql://db.internal:3306/app?useSSL=true&serverTimezone=UTC"),
        Case.of("jdbc:h2:mem:testdb"),
        Case.of("jdbc:oracle:thin:@db.internal:1521:orcl"),
        Case.of("jdbc:sqlserver://db.internal;databaseName=app;encrypt=true"),
        Case.of("jdbc:postgresql://pg-ro.internal:5432/analytics?sslmode=verify-full&ApplicationName=reporting"),
        Case.of("jdbc:mariadb://db.internal:3306/billing?useUnicode=true&characterEncoding=utf8mb4"),
        Case.of("jdbc:h2:file:/var/lib/app/localdb;DB_CLOSE_DELAY=-1;MODE=PostgreSQL"),
        Case.of("jdbc:derby:memory:appdb;create=true"),
        Case.of("jdbc:sqlite:/var/lib/app/cache.db"),
        Case.of("jdbc:clickhouse://ch.internal:8123/telemetry?compress=1"));
  }

  private static List<Case> requestParamCorpus() {
    // Ordinary text submitted to a search form, editor or documentation service.
    return List.of(
        Case.tainted("The <script> element is documented here.", "The <script> element is documented here."),
        Case.tainted("JavaScript: a reference guide", "JavaScript: a reference guide"),
        Case.tainted("I love <b>bold</b> and <i>italic</i> text", "I love <b>bold</b> and <i>italic</i> text"),
        Case.tainted("<p>Hello world</p>", "<p>Hello world</p>"),
        Case.tainted("<div class=\"card\">welcome home</div>", "<div class=\"card\">welcome home</div>"),
        Case.tainted("<ul><li>one</li><li>two</li></ul>", "<ul><li>one</li><li>two</li></ul>"),
        Case.tainted("prices: a < b, c > d", "prices: a < b, c > d"),
        Case.tainted("online surveys and onboarding tips", "online surveys and onboarding tips"),
        Case.tainted("SELECT * FROM users WHERE active = 1", "SELECT * FROM users WHERE active = 1"),
        Case.tainted("Use `git status && git diff` before opening a PR", "Use `git status && git diff` before opening a PR"),
        Case.tainted("Configure Spring with ${app.timeout:30s}", "Configure Spring with ${app.timeout:30s}"),
        Case.tainted("Order #1024 shipped via Express (Tokyo -> Osaka)", "Order #1024 shipped via Express (Tokyo -> Osaka)"),
        Case.tainted("mailto:support@example.com?subject=Help", "mailto:support@example.com?subject=Help"),
        Case.tainted("Filter: status IN ('OPEN','PENDING') AND priority >= 2", "Filter: status IN ('OPEN','PENDING') AND priority >= 2"),
        Case.tainted("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9", "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"),
        Case.tainted("JSESSIONID=9F8E7D6C5B4A.node1", "JSESSIONID=9F8E7D6C5B4A.node1"));
  }

  private static Optional<Detection> cmsRichText(Case c) {
    RequestContext req =
        new RequestContext(
            "POST",
            "/api/cms/articles",
            "lang=en&id=10",
            Map.of("lang", List.of("en"), "id", List.of("10")),
            Map.of("content-type", "application/json", "user-agent", "Mozilla/5.0"),
            c.payload());
    return ENGINE.detectRequest(req.withBodyParameters());
  }

  private static List<Case> cmsRichTextCorpus() {
    return List.of(
        Case.of("{\"title\":\"SQL Injection Defense\",\"markdown\":\"Always use PreparedStatement instead of `' OR 1=1 --`.\"}"),
        Case.of("{\"title\":\"Linux CLI Cheatsheet\",\"markdown\":\"Run `grep -rn error /var/log/app/ | head -n 20` to inspect logs.\"}"),
        Case.of("{\"title\":\"Docker Build Guide\",\"markdown\":\"```bash\\ndocker build -t myapp:latest . && docker push myapp:latest\\n```\"}"),
        Case.of("{\"title\":\"Spring Expression Basics\",\"markdown\":\"Use `#{user.name}` and `${server.port}` in templates.\"}"),
        Case.of("{\"title\":\"XML Security Notes\",\"markdown\":\"Disable external DTDs in DocumentBuilderFactory to prevent XXE.\"}"),
        Case.of("{\"title\":\"JNDI DataSource Setup\",\"markdown\":\"Look up `java:comp/env/jdbc/AppDataSource` from Tomcat context.xml.\"}"),
        Case.of("{\"title\":\"GraphQL Query Example\",\"markdown\":\"query { orders(limit: 10) { id total customer { name } } }\"}"),
        Case.of("{\"title\":\"Markdown Table\",\"markdown\":\"| Env | Endpoint |\\n|---|---|\\n| Prod | https://api.example.com/v1 |\"}"),
        Case.of("{\"title\":\"Release Notes v2.4\",\"markdown\":\"Fixed null pointer in OrderController.java and improved SQL CTE latency.\"}"),
        Case.of("{\"title\":\"Incident Postmortem\",\"markdown\":\"Root cause: timeout calling https://payments.partner.example.com/v1/charge.\"}"),
        Case.of("{\"title\":\"Onboarding Checklist\",\"markdown\":\"1. Clone repo\\n2. Run `./gradlew test`\\n3. Open PR\"}"),
        Case.of("{\"title\":\"Gnuplot Chart Notes\",\"markdown\":\"Use `set title 'Revenue'` and `plot 'data.csv' with lines` for reports.\"}"),
        Case.of("{\"title\":\"Base64 JWT Walkthrough\",\"markdown\":\"Header `eyJhbGciOiJSUzI1NiJ9` decodes to `{alg: RS256}`.\"}"),
        Case.of("{\"title\":\"Regex Reference\",\"markdown\":\"Match semantic versions with `^[0-9]+\\\\.[0-9]+\\\\.[0-9]+$`.\"}"),
        Case.of("{\"title\":\"HTML Email Template\",\"markdown\":\"<p>Hi <strong>Ada</strong>, your invoice #4981 is ready.</p>\"}"),
        Case.of("{\"title\":\"Velocity Template Sample\",\"markdown\":\"#foreach($item in $cart) $item.name #end\"}"),
        Case.of("{\"title\":\"Jira Ticket #8821\",\"markdown\":\"Customer O'Brien reported 404 on /docs/web-inf-guide.html\"}"),
        Case.of("{\"title\":\"Nginx Config Snippet\",\"markdown\":\"location /api/ { proxy_pass http://127.0.0.1:8080; }\"}"));
  }

  private static Optional<Detection> shortParamCollision(Case c) {
    RequestContext req =
        new RequestContext(
            "GET",
            "/api/orders",
            "id=10&or=asc&in=us&en=true&sh=1",
            Map.of(
                "id", List.of("10"),
                "or", List.of("asc"),
                "in", List.of("us"),
                "en", List.of("true"),
                "sh", List.of("1")),
            Map.of("cookie", "JSESSIONID=ABCD1234EF56.node1", "user-agent", "Mozilla/5.0"));
    String kind = c.userParam();
    if ("sql".equals(kind)) return JdbcDetector.detectSql(c.payload(), req);
    if ("cmd".equals(kind)) return ProcessDetector.detectCommand(splitCommand(c.payload()), req);
    if ("url".equals(kind)) return NetworkDestinationDetector.detectUrl(c.payload(), req);
    if ("file".equals(kind)) return FileAccessDetector.detectFileRead(c.payload(), req, false);
    if ("expr".equals(kind)) return CodeExecutionDetector.detectExpression("spel", c.payload(), req);
    return ENGINE.detectRequest(req);
  }

  private static List<Case> shortParamCollisionCorpus() {
    return List.of(
        Case.tainted("SELECT order_id, invoice_no FROM grid_orders ORDER BY created_at ASC LIMIT 1024", "sql"),
        Case.tainted("SELECT id, name FROM entries WHERE region = 'us-east' AND enabled = true", "sql"),
        Case.tainted("SELECT * FROM shipments WHERE tracking_id = 'SH102499'", "sql"),
        Case.tainted("SELECT * FROM inventory WHERE category IN ('books', 'music') ORDER BY title", "sql"),
        Case.tainted("/usr/bin/openssl enc -aes-256-cbc -in /srv/data/grid.dat -out /srv/data/grid.enc", "cmd"),
        Case.tainted("python3 /opt/app/grid_sync.py --region us --batch 1024", "cmd"),
        Case.tainted("git show --oneline origin/main", "cmd"),
        Case.tainted("/usr/bin/convert /srv/media/grid-1024.png /srv/media/thumb-1024.webp", "cmd"),
        Case.tainted("https://api.example.com/v1/orders/1024?include=items&lang=en", "url"),
        Case.tainted("https://cdn.example.com/assets/grid-1024.png", "url"),
        Case.tainted("https://inventory.internal.example.com/shipments/1024", "url"),
        Case.tainted("/srv/app/grid/orders-1024.json", "file"),
        Case.tainted("/srv/app/i18n/messages_en.properties", "file"),
        Case.tainted("/var/cache/app/shipment-1024.html", "file"),
        Case.tainted("order.shippingInfo.enabled && items.size() > 1024", "expr"),
        Case.tainted("grid.origin.indexOf('en') >= 0", "expr"),
        Case.tainted("/api/orders", "request"));
  }

  private static List<Case> xpathCorpus() {
    return List.of(
        Case.of("count(/orders/item)"),
        Case.of("/orders/item[@id='10']/name"),
        Case.of("normalize-space(/orders/note)"),
        Case.of("sum(/orders/item/price)"),
        Case.of("/catalog/book[price > 20]/title"),
        Case.of("string(/invoice/@number)"),
        Case.of("boolean(/response/errors/error)"),
        Case.of("//product[category='electronics']/sku"),
        Case.of("concat(/user/firstName, ' ', /user/lastName)"),
        Case.of("substring(/event/timestamp, 1, 10)"),
        Case.of("translate(/code, 'abc', 'ABC')"),
        Case.of("/report/rows/row[position() <= 50]"));
  }

  private static Optional<Detection> frameworkStartup(Case c) {
    RequestContext empty = RequestContext.empty();
    String kind = c.userParam();
    if ("read".equals(kind)) return FileAccessDetector.detectFileRead(c.payload(), empty, false);
    if ("url".equals(kind)) return NetworkDestinationDetector.detectUrl(c.payload(), empty);
    if ("deser".equals(kind)) return DeserializationDetector.detectDeserialization(c.payload(), empty);
    if ("write".equals(kind)) return HostFileMutationDetector.detectFileWrite(c.payload(), empty);
    return HostFileMutationDetector.detectGeneratedScriptFileWrite("/tmp/reports/chart.plot", c.payload(), empty);
  }

  private static List<Case> frameworkStartupCorpus() {
    return List.of(
        Case.tainted("/opt/tomcat/conf/server.xml", "read"),
        Case.tainted("/opt/tomcat/conf/catalina.properties", "read"),
        Case.tainted("/opt/tomcat/webapps/ROOT/WEB-INF/web.xml", "read"),
        Case.tainted("/usr/lib/jvm/java-21/lib/security/cacerts", "read"),
        Case.tainted("/etc/nsswitch.conf", "read"),
        Case.tainted("file:/opt/tomcat/lib/servlet-api.jar", "url"),
        Case.tainted("jar:file:/app/app.jar!/BOOT-INF/classes/logback-spring.xml", "url"),
        Case.tainted("https://repo.spring.io/release/org/springframework/boot/", "url"),
        Case.tainted("org.apache.catalina.session.StandardSession", "deser"),
        Case.tainted("org.springframework.web.servlet.DispatcherServlet", "deser"),
        Case.tainted("com.zaxxer.hikari.HikariConfig", "deser"),
        Case.tainted("ch.qos.logback.classic.LoggerContext", "deser"),
        Case.tainted("/opt/tomcat/work/Catalina/localhost/ROOT/SESSIONS.ser", "write"),
        Case.tainted("/var/log/tomcat/catalina.2026-12-02.log", "write"),
        Case.tainted("set title 'Monthly Revenue'; set xlabel 'Month'; plot 'sales.dat' with lines", "plot"),
        Case.tainted("set terminal png size 800,600; set output 'chart.png'; plot sin(x)", "plot"));
  }

  /**
   * Bodies an application reads, with the content type their shape names: the request rules run on the body
   * as the agents decide a body state (its values added to the parameters), then ordinary sinks run in that
   * request, some reusing a body value as applications do (a host to ping, a report file name, a customer name).
   */
  private static Optional<Detection> requestBody(Case c) {
    RequestContext request = new RequestContext("POST", "/api/orders", "", Map.of(),
        Map.of("content-type", contentType(c.payload()), "user-agent", "Mozilla/5.0"), c.payload());
    Optional<Detection> found = ENGINE.detectRequest(request.withBodyParameters());
    if (found.isEmpty()) found = ProcessDetector.detectCommand(List.of("ping", "-c", "1", "127.0.0.1"), request);
    if (found.isEmpty()) found = ProcessDetector.detectCommand(List.of("/bin/sh", "-c", "convert weekly.png weekly.pdf"), request);
    if (found.isEmpty()) found = FileAccessDetector.detectFileRead("/srv/app/reports/weekly.csv", request, false);
    if (found.isEmpty()) found = JdbcDetector.detectSql("SELECT id, name FROM customers WHERE name = 'Ada Lovelace' ORDER BY id", request);
    if (found.isEmpty()) found = NetworkDestinationDetector.detectUrl("https://api.example.com/v1/rates?currency=EUR", request);
    if (found.isEmpty()) found = HostFileMutationDetector.detectFileWrite("/srv/app/uploads/weekly.pdf", request);
    return found;
  }

  private static String contentType(String body) {
    if (body.startsWith("[{\"op\"")) return "application/json-patch+json";
    if (body.startsWith("{") || body.startsWith("[")) return "application/json";
    if (body.startsWith("<")) return "application/xml";
    return body.contains("=") && !body.contains(" ") ? "application/x-www-form-urlencoded" : "text/plain";
  }

  private static List<Case> requestBodyCorpus() {
    return List.of(
        Case.of("{\"host\":\"127.0.0.1\",\"count\":1}"),
        Case.of("{\"report\":\"weekly.csv\",\"format\":\"pdf\",\"name\":\"Ada Lovelace\"}"),
        Case.of("{\"note\":\"run `ls -la; cat /etc/hosts` && echo done | tee /tmp/x\",\"tags\":[\"ops\",\"a&b\"]}"),
        Case.of("{\"query\":\"SELECT * FROM t WHERE a = 1 OR 1=1 -- comment\",\"sort\":\"name desc\"}"),
        Case.of("{\"links\":[\"https://example.com/docs?page=2&lang=en\",\"http://localhost:8080/health\"],\"callback\":\"https://hooks.example.com/x\"}"),
        Case.of("{\"paths\":[\"/var/log/app/server.log\",\"../shared/readme.md\",\"C:\\\\Users\\\\me\\\\notes.txt\"]}"),
        Case.of("{\"template\":\"Hello ${name}, your order #{id} ships on {{date}}\",\"expression\":\"price * qty\"}"),
        Case.of("{\"user\":{\"name\":\"\u00c5sa\",\"city\":\"\u6771\u4eac\",\"emoji\":\"\ud83d\ude00\"},\"password\":\"correct horse\"}"),
        Case.of("[{\"op\":\"replace\",\"path\":\"/lastname\",\"value\":\"vulhub\"},{\"op\":\"add\",\"path\":\"/tags/-\",\"value\":\"x\"}]"),
        Case.of("host=127.0.0.1&report=weekly.csv&note=a%26b+%7C+c"),
        Case.of("<order><id>3</id><note>ships &amp; tracks</note><type>express</type></order>"),
        Case.of("weekly report: cat /etc/hosts is an example; DROP is a verb here"));
  }

  private static List<Case> base64Corpus() {
    return List.of(
        Case.of("SGVsbG8sIHdvcmxkIQ=="),
        Case.of("A".repeat(64) + "AA=="),
        Case.of("A".repeat(65) + "A=="),
        Case.of("A".repeat(64) + "AAA="),
        Case.of("A".repeat(64) + "AAAA"),
        Case.tainted("A".repeat(64) + "AA==", "urlsafe"),
        Case.tainted("A".repeat(66), "urlsafe"),
        Case.tainted("A".repeat(64) + "A=\\nA=", "mime"),
        Case.of("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"),
        Case.tainted("eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFkYSBMb3ZlbGFjZSJ9", "urlsafe"),
        Case.of("dXNlcm5hbWU9YWRhJmZvcm1hdD1qc29u"),
        Case.of("PG9yZGVyPjxpZD4xMDwvaWQ+PC9vcmRlcj4="));
  }

  private static String abbreviate(String value) {
    if (value == null) {
      return "";
    }
    return value.length() <= 80 ? value : value.substring(0, 77) + "...";
  }
}

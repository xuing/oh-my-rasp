# OhMyRASP False-Positive Report

> **Generated** by `scripts/FpReport.java` against the real detector classes.
> Re-run via `scripts/run-fp-report.sh` after changing detectors.

## Method

A curated corpus of **416** benign-but-plausible inputs across **33** detector categories is run through the engine. Each input is presented with a realistic request context; where a value would be user-supplied it is placed in a request parameter so taint-aware detectors evaluate it as in production. A *false positive* is any detector returning a detection for legitimate input. This is a detector-precision probe on benign traffic, **not** a production-traffic false-positive rate.

## Result

| Category | Benign inputs | False positives | FP rate |
|----------|--------------:|----------------:|--------:|
| Internationalized report routes | 7 | 0 | 0.0% |
| Static asset bundle queries | 3 | 0 | 0.0% |
| Report field metadata | 2 | 0 | 0.0% |
| SQL queries | 49 | 0 | 0.0% |
| OS commands | 36 | 0 | 0.0% |
| Inline shell reports | 3 | 0 | 0.0% |
| Process dispatch | 4 | 0 | 0.0% |
| Spark job descriptors | 1 | 0 | 0.0% |
| YARN job descriptors | 2 | 0 | 0.0% |
| Outbound URLs | 38 | 0 | 0.0% |
| File reads | 28 | 0 | 0.0% |
| Directory listings | 4 | 0 | 0.0% |
| Temporary report output | 3 | 0 | 0.0% |
| File writes | 14 | 0 | 0.0% |
| File deletes | 4 | 0 | 0.0% |
| Archive writes | 5 | 0 | 0.0% |
| Deserialization classes | 30 | 0 | 0.0% |
| Fastjson class resource probes | 8 | 0 | 0.0% |
| Expressions | 12 | 0 | 0.0% |
| OGNL expressions | 12 | 0 | 0.0% |
| JNDI names | 8 | 0 | 0.0% |
| DNS lookups | 12 | 0 | 0.0% |
| Ordinary deployment uploads | 3 | 0 | 0.0% |
| Upload filenames | 12 | 0 | 0.0% |
| JDBC URLs | 11 | 0 | 0.0% |
| Application response markup | 2 | 0 | 0.0% |
| Request parameters | 16 | 0 | 0.0% |
| CMS rich text & security docs | 18 | 0 | 0.0% |
| Short-parameter collision resistance | 17 | 0 | 0.0% |
| XPath queries | 12 | 0 | 0.0% |
| Framework startup & classloading | 16 | 0 | 0.0% |
| Request bodies | 12 | 0 | 0.0% |
| Base64 decoding | 12 | 0 | 0.0% |
| **Overall** | **416** | **0** | **0.0%** |

No false positives observed across the corpus.

## Corpus

<details><summary>All benign inputs tested</summary>

**Internationalized report routes**

- `/admin/reports/資料`
- `/admin/reports/%E6%9D%B1%E4%BA%AC`
- `/admin/reports/%C5%81%C3%B3d%C5%BA`
- `/admin/reports/%F0%9F%93%8A`
- `/admin/reports/%25E6%259D%25B1`
- `/admin/reports/%31%32-%F0%9F%93%8A.csv`
- `/docs/web-inf-guide.html`

**Static asset bundle queries**

- `/css/base.css&/css/app.css`
- `/WEB-INF/web.xml`
- `q=%2557EB-INF/web.xml`

**Report field metadata**

- `{"orders":[{"type":"# report heading"}]}`
- `{"table":"reports","column":"Select title"}`

**SQL queries**

- `select * from notes where title = 'union select'` (user input: `union select`)
- `select * from notes where label = 'build--release'` (user input: `build--release`)
- `insert into audit(message) values ('user''s sleep(5) example')`
- `/* mapped query */ select id from orders where id = 42` (user input: `42`)
- `select 'SQLJ.INSTALL_JAR( documentation' as excerpt`
- `/* CREATE ALIAS using ProcessBuilder is documented separately */ select 7`
- `select 'RUNSCRIPT FROM https://docs.invalid/manual' as excerpt`
- `select 'catalog'; select 2` (user input: `catalog`)
- `select id from orders where state = 'paid' -- billing report` (user input: `paid`)
- `select id from catalog -- describes information_schema in the manual`
- `select table_name from information_schema.tables`
- `select id from orders where id = 42 union select id from returns` (user input: `42`)
- `select id from invoices union /* archived */ all select id from archived_invo...`
- `select 'union select' as title union select description from articles` (user input: `union select`)
- `select id from orders where state='OPEN' and 1=1` (user input: `OPEN`)
- `select id from orders where state='OPEN' or 1=0` (user input: `OPEN`)
- `select id from orders where state='PAID' or 1=1.5` (user input: `PAID`)
- `select id, name from users where status = 'active'`
- `select * from orders where customer = 'O''Brien'` (user input: `O'Brien`)
- `select * from products where price between 100 and 200`
- `update sessions set last_seen = now() where id = 42` (user input: `42`)
- `select * from logs where message like '%timeout%'` (user input: `timeout`)
- `select email from users where id = 1001` (user input: `1001`)
- `insert into audit(action, actor) values('login', 'alice')` (user input: `alice`)
- `select * from catalog where title = 'The Lord of the Rings'` (user input: `The Lord of the Rings`)
- `select count(*) from orders where created_at > now() - interval '1 day'`
- `select * from cities where name = 'Côte d''Or'` (user input: `Côte d'Or`)
- `select id, name from test_case where project_id = 'p1' order by name asc` (user input: `asc`)
- `select id, name from test_case where project_id = 'p1' order by update_time desc` (user input: `desc`)
- `WITH recent AS (SELECT id, user_id, total FROM orders WHERE created_at >= '20...` (user input: `2026-01-01`)
- `SELECT id, dept, salary, ROW_NUMBER() OVER (PARTITION BY dept ORDER BY salary...` (user input: `engineering`)
- `SELECT id, payload->>'status' AS status FROM jobs WHERE payload @> '{"queue":...` (user input: `default`)
- `WITH RECURSIVE tree AS (SELECT id, parent_id FROM categories WHERE parent_id ...`
- `CREATE TABLE IF NOT EXISTS schema_migrations (version VARCHAR(64) PRIMARY KEY...`
- `ALTER TABLE orders ADD COLUMN IF NOT EXISTS tracking_code VARCHAR(128)`
- `SELECT H2VERSION()`
- `CALL SYSCS_UTIL.SYSCS_COMPRESS_TABLE('APP', 'ORDERS', 1)`
- `SELECT o.id, c.name FROM orders o LEFT JOIN customers c ON o.customer_id = c....` (user input: `APAC`)
- `SELECT id, title FROM articles WHERE body LIKE '%SELECT * FROM users%' AND pu...` (user input: `SELECT * FROM users`)
- `INSERT INTO audit_log (actor, note) VALUES ('alice', 'reviewed UNION SELECT m...` (user input: `alice`)
- `UPDATE feature_flags SET enabled = false WHERE key = 'legacy_export' AND env ...` (user input: `staging`)
- `SELECT COALESCE(nickname, full_name) AS display_name FROM users WHERE id = 10` (user input: `10`)
- `SELECT id, amount FROM grid_orders WHERE state = 'OPEN' ORDER BY created_at D...` (user input: `id`)
- `SELECT id, amount FROM grid_orders WHERE state = 'OPEN' ORDER BY created_at D...` (user input: `or`)
- `SELECT id, amount FROM grid_orders WHERE state = 'OPEN' ORDER BY created_at D...` (user input: `10`)
- `MERGE INTO inventory AS target USING staging_inventory AS src ON target.sku =...`
- `SELECT DATE_TRUNC('day', created_at) AS day, COUNT(*) FROM events GROUP BY 1 ...`
- `SELECT id, tags FROM docs WHERE 'union' = ANY(tags) AND lang = 'en'` (user input: `en`)
- `SELECT * FROM invoices WHERE description = 'Credit memo -- Q2 adjustment' AND...` (user input: `2026`)

**OS commands**

- `printf %s O'Brien` (user input: `O'Brien`)
- `printf %s R&D` (user input: `R&D`)
- `printf %s Q1;Q2` (user input: `Q1;Q2`)
- `printf %s June|July` (user input: `June|July`)
- `echo curl http://probe.dnslog.cn/a`
- `curl http://notdnslog.cn/report`
- `curl https://reports.example.test/guide/dnslog.cn/a`
- `curl -o probe.dnslog.cn https://reports.example.test/weekly`
- `printf %s cat /etc/passwd`
- `cat /etc/passwd.example`
- `git status`
- `/usr/bin/convert input.png output.jpg`
- `ffmpeg -i input.mp4 -vcodec copy output.mp4`
- `ls -la /var/app/data`
- `python3 /opt/app/report.py --month 2026-05` (user input: `2026-05`)
- `tar czf backup.tgz /var/app/uploads`
- `node /srv/app/index.js`
- `/usr/bin/pdftoppm -png /tmp/in.pdf /tmp/out`
- `git log -n 20 --oneline`
- `git diff --stat HEAD~1 HEAD`
- `mvn -B -DskipTests package`
- `./gradlew --no-daemon test`
- `openssl x509 -in /etc/ssl/certs/app.pem -noout -dates`
- `gs -sDEVICE=pdfwrite -dNOPAUSE -dBATCH -sOutputFile=/tmp/out.pdf /tmp/in.pdf`
- `wkhtmltopdf --quiet /tmp/invoice.html /tmp/invoice.pdf`
- `unzip -l /srv/app/releases/assets.zip`
- `gzip -k /var/log/app/archive-2026.log`
- `rsync -az /srv/static/ /var/www/static/`
- `curl -sS https://api.github.com/repos/example/project/releases/latest`
- `docker inspect --format {{.State.Status}} web-worker`
- `kubectl get pods -n production -o json`
- `jq .version /opt/app/package.json`
- `python3 /opt/app/export.py --tenant acme --page 10` (user input: `10`)
- `ffmpeg -i /srv/media/clip-1024.mp4 -vf scale=1280:-1 /srv/media/out.mp4` (user input: `10`)
- `/usr/bin/openssl dgst -sha256 /srv/app/artifacts/order-grid.bin` (user input: `id`)
- `git show --stat 2026-release-notes` (user input: `or`)

**Inline shell reports**

- `printf '%s' 'example: cat /etc/passwd'`
- `printf '%s' weekly # example: cat /etc/passwd`
- `cat /etc/passwd.example`

**Process dispatch**

- `java.lang.reflect.Method`
- `example.spelling.MonthlyReport`
- `example.javascriptnotes.Catalog`
- `example.velocitymetrics.Recorder`

**Spark job descriptors**

- `{"action":"CreateSubmissionRequest","appResource":"https://artifacts.example....`

**YARN job descriptors**

- `{"am-container-spec":{"commands":{"command":"java reports.Weekly"}}}`
- `{"am-container-spec":{"commands":{"command":"echo cat /etc/passwd"}}}`

**Outbound URLs**

- `https://orders.example.test/api/orders/4981` (user input: `4981`)
- `https://search.example.test/?q=invoice` (user input: `invoice`)
- `http://10.2.3.4/actuator/health`
- `http://127.0.0.1/ready`
- `http://169.254.169.253/status`
- `http://[fe80::a%25FloorA]/report` (user input: `http://[fe80::a%25floora]/report`)
- `http://127.0.0.1/admin/reports`
- `http://10.0.0.5/admin/report-10` (user input: `10`)
- `https://reports.example.test/weekly` (user input: `https://reports.example.test/weekly`)
- `https://169.254.169.254.docs.example.test/reference`
- `https://docs.example.test/latest/meta-data/guide`
- `https://0xdocs.example.test/reference`
- `https://notdnslog.cn/status`
- `https://images.example.test/preview?src=https://cdn.example.test/image` (user input: `https://cdn.example.test/image`)
- `file:/srv/orders/lib/compiler.jar`
- `file:/opt/orders/WEB-INF/templates.xml`
- `file:/srv/orders/reports/4981.json` (user input: `4981`)
- `https://api.stripe.com/v1/charges`
- `https://hooks.slack.com/services/T000/B000/abcdef`
- `https://www.googleapis.com/oauth2/v3/certs`
- `https://cdn.example.com/assets/logo.png`
- `https://payments.partner.example.com/api/charge`
- `https://graph.microsoft.com/v1.0/me`
- `https://login.microsoftonline.com/common/discovery/v2.0/keys`
- `https://sts.ap-northeast-1.amazonaws.com/`
- `https://s3.us-east-1.amazonaws.com/public-assets/logo.svg`
- `https://repo1.maven.org/maven2/org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.pom`
- `https://registry.npmjs.org/@types/node`
- `https://api.openai.com/v1/models`
- `https://api.sendgrid.com/v3/mail/send`
- `https://api.twilio.com/2010-04-01/Accounts`
- `https://sentry.io/api/42/envelope/`
- `https://collector.otel.example.com:4318/v1/traces`
- `jar:file:/opt/tomcat/lib/catalina.jar!/org/apache/catalina/Server.class`
- `jar:file:/app/service.jar!/BOOT-INF/classes/application.yml`
- `https://api.partner.example.com/v2/invoices?order_id=1024&lang=en` (user input: `id`)
- `https://api.partner.example.com/v2/invoices?order_id=1024&lang=en` (user input: `en`)
- `https://maps.googleapis.com/maps/api/geocode/json?address=Tokyo` (user input: `Tokyo`)

**File reads**

- `/etc/ssl/certs/ca-certificates.crt`
- `/proc/self/status`
- `/srv/reports/snapshot/etc/passwd`
- `/etc/hosts` (user input: `hosts`)
- `/srv/orders/4981.json` (user input: `4981`)
- `/srv/orders/4981.json` (user input: `/srv/orders/4981.json`)
- `/srv/reports/annual.csv` (user input: `/srv/reports/annual.csv`)
- `/srv/catalog/index` (user input: `/srv/catalog/index`)
- `/srv/reports/annual.csv` (user input: `annual.csv`)
- `/srv/images/drafts/../thumb.png` (user input: `drafts/../thumb.png`)
- `/var/app/uploads/photo.jpg`
- `/opt/app/config/application.yml`
- `/srv/data/reports/2026-05.csv`
- `/home/appuser/.config/app/settings.json`
- `/var/app/templates/invoice.html`
- `/etc/localtime`
- `/etc/resolv.conf`
- `/usr/share/zoneinfo/UTC`
- `/proc/self/cgroup`
- `/proc/cpuinfo`
- `/opt/tomcat/conf/logging.properties`
- `/opt/tomcat/work/Catalina/localhost/ROOT/org/apache/jsp/index_jsp.class`
- `/app/BOOT-INF/classes/META-INF/spring.factories`
- `/app/BOOT-INF/lib/jackson-databind-2.18.0.jar`
- `/var/cache/app/i18n/messages_ja.properties`
- `/srv/orders/grid/order-1024.pdf` (user input: `id`)
- `/srv/orders/grid/order-1024.pdf` (user input: `or`)
- `/srv/orders/grid/order-1024.pdf` (user input: `10`)

**Directory listings**

- `/srv/orders/exports` (user input: `orders`)
- `/srv/reports/catalog` (user input: `/srv/reports/catalog`)
- `/etc`
- `/proc`

**Temporary report output**

- `{"api":"Runtime.exec(String)","report":"weekly"}` (user input: `weekly`)
- `{"label":"Runtime.exec(String)"}` (user input: `Runtime.exec(String)`)
- `# reference: system("printf weekly")` (user input: `system("printf weekly")`)

**File writes**

- `/var/app/uploads/avatar-1001.png`
- `/tmp/app-export-2026-05.csv`
- `/srv/data/cache/thumb-42.jpg`
- `weekly.txt::$DATA`
- `index.txt::$INDEX`
- `/var/app/logs/audit-2026-06-06.log`
- `/tmp/tomcat-docbase/export-2026.xlsx`
- `/var/cache/app/thumbnails/item-99.webp`
- `/srv/app/reports/q2-summary.pdf`
- `/srv/app/exports/customers.json`
- `/var/lib/app/lucene/segments_3`
- `/tmp/chart-2026.svg`
- `/var/app/tmp/upload-part-001.tmp`
- `/srv/app/static/bundle.min.css`

**File deletes**

- `/srv/reports/report-10.txt` (user input: `10`)
- `/srv/reports/invoice.csv` (user input: `invoice.csv`)
- `/srv/reports/invoice.csv` (user input: `/srv/reports/invoice.csv`)
- `/srv/app/WEB-INF/work.csv` (user input: `/srv/app/WEB-INF/work.csv`)

**Archive writes**

- `/srv/orders/drafts/../report.csv` (user input: `drafts/../report.csv`)
- `/srv/orders/report.csv` (user input: `../report.csv`)
- `/srv/orders/../orders/report.csv` (user input: `../orders/report.csv`)
- `/srv/orders/notes/report.csv` (user input: `/notes/report.csv`)
- `/srv/orders/drafts/../report.csv.bak` (user input: `../report.csv`)

**Deserialization classes**

- `java.util.ArrayList`
- `java.lang.String`
- `com.myapp.dto.OrderDto`
- `java.time.Instant`
- `java.util.LinkedHashMap`
- `com.myapp.model.Customer`
- `org.apache.commons.collections.functors.ChainedTransformer`
- `org.apache.commons.collections.functors.ConstantTransformer`
- `org.apache.commons.collections.functors.EqualPredicate`
- `org.apache.commons.collections4.functors.ChainedTransformer`
- `org.apache.commons.collections4.functors.ConstantTransformer`
- `org.apache.commons.collections4.functors.EqualPredicate`
- `javax.management.BadAttributeValueExpException`
- `org.codehaus.groovy.runtime.GStringImpl`
- `org.codehaus.groovy.runtime.NumberAwareComparator`
- `org.apache.commons.beanutils.BasicDynaBean`
- `org.apache.commons.beanutils.BasicDynaClass`
- `org.apache.commons.beanutils.DynaProperty`
- `java.util.UUID`
- `java.math.BigDecimal`
- `java.time.LocalDateTime`
- `java.time.ZonedDateTime`
- `java.util.concurrent.ConcurrentHashMap`
- `org.springframework.security.core.userdetails.User`
- `org.springframework.session.MapSession`
- `com.fasterxml.jackson.databind.node.ObjectNode`
- `org.hibernate.collection.spi.PersistentBag`
- `io.netty.handler.codec.http.DefaultHttpHeaders`
- `org.apache.kafka.clients.consumer.ConsumerRecord`
- `io.opentelemetry.api.trace.SpanContext`

**Fastjson class resource probes**

- `com/example/orders/Order.class`
- `com/example/http/HttpClientConfig.class`
- `org/example/jar/JarArchiveReader.class`
- `org/example/proc/ProcMetrics$Snapshot.class`
- `jar:file:/opt/app/lib/models.jar!/Order.class`
- `jar:file:/DEV/FD/7!/Order.class`
- `jar:file://dev/fd/7!/Order.class`
- `jar:file:/dev/fd/report.jar!/Order.class`

**Expressions**

- `#{user.displayName}`
- `order.total > 100 ? 'priority' : 'standard'`
- `items[0].price * quantity`
- `customer.firstName + ' ' + customer.lastName`
- `#{T(java.lang.Math).max(a, b)}`
- `#{#root.methodName + ':' + #args[0]}`
- `hasRole('ROLE_USER') and #accountId == authentication.principal.id`
- `T(java.time.LocalDate).now().plusDays(7)`
- `items.?[price > 10].![name]`
- `${app.feature.enabled:false}`
- `${spring.application.name:orders-service}`
- `status == 'ACTIVE' && count > 0`

**OGNL expressions**

- `user.name`
- `#session.username`
- `top.id`
- `address.city`
- `person.age > 18`
- `%{getText('label.welcome')}`
- `order.items.size()`
- `#request.locale.language`
- `invoices.{? #this.paid == true}`
- `customer.tier == 'GOLD' ? 0.15 : 0.0`
- `pagination.currentPage + 1`
- `categories.{name}`

**JNDI names**

- `java:comp/env/jdbc/AppDataSource`
- `java:comp/env/jms/QueueConnectionFactory`
- `java:global/AppEjb/UserService`
- `java:comp/UserTransaction`
- `java:comp/env/mail/NotificationSession`
- `java:app/billing/InvoiceRepository`
- `java:module/AuditLogger`
- `java:comp/env/cache/SessionStore`

**DNS lookups**

- `api.partner.example.com`
- `db-primary.internal.example.com`
- `notdnslog.cn`
- `catalog.nonceye.io.`
- `smtp.example.com`
- `storage.googleapis.com`
- `redis-cluster.prod.svc.cluster.local`
- `kafka-0.kafka-headless.prod.svc.cluster.local`
- `s3.ap-northeast-1.amazonaws.com`
- `hooks.slack.com`
- `cdn.jsdelivr.net`
- `registry.hub.docker.com`

**Ordinary deployment uploads**

- `weekly.jar`
- `component.war`
- `connector.ear`

**Upload filenames**

- `vacation-photo.jpg`
- `Q2-report-2026.pdf`
- `avatar.png`
- `export-2026-06.csv`
- `slides.pptx`
- `resume.docx`
- `product-spec.xlsx`
- `diagram.svg`
- `archive-2026.zip`
- `recording.mp4`
- `banner.webp`
- `dataset.parquet`

**JDBC URLs**

- `jdbc:postgresql://db.internal:5432/app`
- `jdbc:mysql://db.internal:3306/app?useSSL=true&serverTimezone=UTC`
- `jdbc:h2:mem:testdb`
- `jdbc:oracle:thin:@db.internal:1521:orcl`
- `jdbc:sqlserver://db.internal;databaseName=app;encrypt=true`
- `jdbc:postgresql://pg-ro.internal:5432/analytics?sslmode=verify-full&Applicati...`
- `jdbc:mariadb://db.internal:3306/billing?useUnicode=true&characterEncoding=utf...`
- `jdbc:h2:file:/var/lib/app/localdb;DB_CLOSE_DELAY=-1;MODE=PostgreSQL`
- `jdbc:derby:memory:appdb;create=true`
- `jdbc:sqlite:/var/lib/app/cache.db`
- `jdbc:clickhouse://ch.internal:8123/telemetry?compress=1`

**Application response markup**

- `<script src='/assets/report.js'></script>` (user input: `weekly`)
- `<p>&lt;script&gt;</p>` (user input: `<script>`)

**Request parameters**

- `The <script> element is documented here.` (user input: `The <script> element is documented here.`)
- `JavaScript: a reference guide` (user input: `JavaScript: a reference guide`)
- `I love <b>bold</b> and <i>italic</i> text` (user input: `I love <b>bold</b> and <i>italic</i> text`)
- `<p>Hello world</p>` (user input: `<p>Hello world</p>`)
- `<div class="card">welcome home</div>` (user input: `<div class="card">welcome home</div>`)
- `<ul><li>one</li><li>two</li></ul>` (user input: `<ul><li>one</li><li>two</li></ul>`)
- `prices: a < b, c > d` (user input: `prices: a < b, c > d`)
- `online surveys and onboarding tips` (user input: `online surveys and onboarding tips`)
- `SELECT * FROM users WHERE active = 1` (user input: `SELECT * FROM users WHERE active = 1`)
- `Use `git status && git diff` before opening a PR` (user input: `Use `git status && git diff` before opening a PR`)
- `Configure Spring with ${app.timeout:30s}` (user input: `Configure Spring with ${app.timeout:30s}`)
- `Order #1024 shipped via Express (Tokyo -> Osaka)` (user input: `Order #1024 shipped via Express (Tokyo -> Osaka)`)
- `mailto:support@example.com?subject=Help` (user input: `mailto:support@example.com?subject=Help`)
- `Filter: status IN ('OPEN','PENDING') AND priority >= 2` (user input: `Filter: status IN ('OPEN','PENDING') AND priority >= 2`)
- `eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9` (user input: `eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9`)
- `JSESSIONID=9F8E7D6C5B4A.node1` (user input: `JSESSIONID=9F8E7D6C5B4A.node1`)

**CMS rich text & security docs**

- `{"title":"SQL Injection Defense","markdown":"Always use PreparedStatement ins...`
- `{"title":"Linux CLI Cheatsheet","markdown":"Run `grep -rn error /var/log/app/...`
- `{"title":"Docker Build Guide","markdown":"```bash\ndocker build -t myapp:late...`
- `{"title":"Spring Expression Basics","markdown":"Use `#{user.name}` and `${ser...`
- `{"title":"XML Security Notes","markdown":"Disable external DTDs in DocumentBu...`
- `{"title":"JNDI DataSource Setup","markdown":"Look up `java:comp/env/jdbc/AppD...`
- `{"title":"GraphQL Query Example","markdown":"query { orders(limit: 10) { id t...`
- `{"title":"Markdown Table","markdown":"| Env | Endpoint |\n|---|---|\n| Prod |...`
- `{"title":"Release Notes v2.4","markdown":"Fixed null pointer in OrderControll...`
- `{"title":"Incident Postmortem","markdown":"Root cause: timeout calling https:...`
- `{"title":"Onboarding Checklist","markdown":"1. Clone repo\n2. Run `./gradlew ...`
- `{"title":"Gnuplot Chart Notes","markdown":"Use `set title 'Revenue'` and `plo...`
- `{"title":"Base64 JWT Walkthrough","markdown":"Header `eyJhbGciOiJSUzI1NiJ9` d...`
- `{"title":"Regex Reference","markdown":"Match semantic versions with `^[0-9]+\...`
- `{"title":"HTML Email Template","markdown":"<p>Hi <strong>Ada</strong>, your i...`
- `{"title":"Velocity Template Sample","markdown":"#foreach($item in $cart) $ite...`
- `{"title":"Jira Ticket #8821","markdown":"Customer O'Brien reported 404 on /do...`
- `{"title":"Nginx Config Snippet","markdown":"location /api/ { proxy_pass http:...`

**Short-parameter collision resistance**

- `SELECT order_id, invoice_no FROM grid_orders ORDER BY created_at ASC LIMIT 1024` (user input: `sql`)
- `SELECT id, name FROM entries WHERE region = 'us-east' AND enabled = true` (user input: `sql`)
- `SELECT * FROM shipments WHERE tracking_id = 'SH102499'` (user input: `sql`)
- `SELECT * FROM inventory WHERE category IN ('books', 'music') ORDER BY title` (user input: `sql`)
- `/usr/bin/openssl enc -aes-256-cbc -in /srv/data/grid.dat -out /srv/data/grid.enc` (user input: `cmd`)
- `python3 /opt/app/grid_sync.py --region us --batch 1024` (user input: `cmd`)
- `git show --oneline origin/main` (user input: `cmd`)
- `/usr/bin/convert /srv/media/grid-1024.png /srv/media/thumb-1024.webp` (user input: `cmd`)
- `https://api.example.com/v1/orders/1024?include=items&lang=en` (user input: `url`)
- `https://cdn.example.com/assets/grid-1024.png` (user input: `url`)
- `https://inventory.internal.example.com/shipments/1024` (user input: `url`)
- `/srv/app/grid/orders-1024.json` (user input: `file`)
- `/srv/app/i18n/messages_en.properties` (user input: `file`)
- `/var/cache/app/shipment-1024.html` (user input: `file`)
- `order.shippingInfo.enabled && items.size() > 1024` (user input: `expr`)
- `grid.origin.indexOf('en') >= 0` (user input: `expr`)
- `/api/orders` (user input: `request`)

**XPath queries**

- `count(/orders/item)`
- `/orders/item[@id='10']/name`
- `normalize-space(/orders/note)`
- `sum(/orders/item/price)`
- `/catalog/book[price > 20]/title`
- `string(/invoice/@number)`
- `boolean(/response/errors/error)`
- `//product[category='electronics']/sku`
- `concat(/user/firstName, ' ', /user/lastName)`
- `substring(/event/timestamp, 1, 10)`
- `translate(/code, 'abc', 'ABC')`
- `/report/rows/row[position() <= 50]`

**Framework startup & classloading**

- `/opt/tomcat/conf/server.xml` (user input: `read`)
- `/opt/tomcat/conf/catalina.properties` (user input: `read`)
- `/opt/tomcat/webapps/ROOT/WEB-INF/web.xml` (user input: `read`)
- `/usr/lib/jvm/java-21/lib/security/cacerts` (user input: `read`)
- `/etc/nsswitch.conf` (user input: `read`)
- `file:/opt/tomcat/lib/servlet-api.jar` (user input: `url`)
- `jar:file:/app/app.jar!/BOOT-INF/classes/logback-spring.xml` (user input: `url`)
- `https://repo.spring.io/release/org/springframework/boot/` (user input: `url`)
- `org.apache.catalina.session.StandardSession` (user input: `deser`)
- `org.springframework.web.servlet.DispatcherServlet` (user input: `deser`)
- `com.zaxxer.hikari.HikariConfig` (user input: `deser`)
- `ch.qos.logback.classic.LoggerContext` (user input: `deser`)
- `/opt/tomcat/work/Catalina/localhost/ROOT/SESSIONS.ser` (user input: `write`)
- `/var/log/tomcat/catalina.2026-12-02.log` (user input: `write`)
- `set title 'Monthly Revenue'; set xlabel 'Month'; plot 'sales.dat' with lines` (user input: `plot`)
- `set terminal png size 800,600; set output 'chart.png'; plot sin(x)` (user input: `plot`)

**Request bodies**

- `{"host":"127.0.0.1","count":1}`
- `{"report":"weekly.csv","format":"pdf","name":"Ada Lovelace"}`
- `{"note":"run `ls -la; cat /etc/hosts` && echo done | tee /tmp/x","tags":["ops...`
- `{"query":"SELECT * FROM t WHERE a = 1 OR 1=1 -- comment","sort":"name desc"}`
- `{"links":["https://example.com/docs?page=2&lang=en","http://localhost:8080/he...`
- `{"paths":["/var/log/app/server.log","../shared/readme.md","C:\\Users\\me\\not...`
- `{"template":"Hello ${name}, your order #{id} ships on {{date}}","expression":...`
- `{"user":{"name":"Åsa","city":"東京","emoji":"😀"},"password":"correct horse"}`
- `[{"op":"replace","path":"/lastname","value":"vulhub"},{"op":"add","path":"/ta...`
- `host=127.0.0.1&report=weekly.csv&note=a%26b+%7C+c`
- `<order><id>3</id><note>ships &amp; tracks</note><type>express</type></order>`
- `weekly report: cat /etc/hosts is an example; DROP is a verb here`

**Base64 decoding**

- `SGVsbG8sIHdvcmxkIQ==`
- `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==`
- `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==`
- `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=`
- `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`
- `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==` (user input: `urlsafe`)
- `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA` (user input: `urlsafe`)
- `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nA=` (user input: `mime`)
- `eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9`
- `eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFkYSBMb3ZlbGFjZSJ9` (user input: `urlsafe`)
- `dXNlcm5hbWU9YWRhJmZvcm1hdD1qc29u`
- `PG9yZGVyPjxpZD4xMDwvaWQ+PC9vcmRlcj4=`

</details>

"""Kafka UI (kafbat), a server without servlets, before a broker, a Kafka Connect and a schema registry inside: people make topics, send and find messages, and add another cluster."""
import json
import time
import urllib.parse

KAFKA = "apache/kafka:4.4.0"
BROKER = """export KAFKA_ADVERTISED_LISTENERS="NAME://broker.kafkaui.example:9092,NUMBER://$(hostname -i | cut -d' ' -f1):9094"
exec /__cacert_entrypoint.sh /etc/kafka/docker/run"""
CONNECT = """cat > /tmp/connect.properties <<'END'
bootstrap.servers=broker.kafkaui.example:9092
group.id=connect
key.converter=org.apache.kafka.connect.storage.StringConverter
value.converter=org.apache.kafka.connect.storage.StringConverter
offset.storage.topic=connect-offsets
offset.storage.replication.factor=1
config.storage.topic=connect-configs
config.storage.replication.factor=1
status.storage.topic=connect-status
status.storage.replication.factor=1
plugin.path=/opt/kafka/libs/connect-file-4.4.0.jar
listeners=http://0.0.0.0:8083
END
printf '%s\\n' "O'Brien & Sons; a < b" '50% off; today only' > /tmp/news.txt
exec /opt/kafka/bin/connect-distributed.sh /tmp/connect.properties"""
ORDER = {"type": "record", "name": "Order", "namespace": "example.shop", "doc": "What O'Brien & Sons buy; a < b", "fields": [{"name": "shop", "type": "string"}, {"name": "size", "type": "int", "default": 1}]}
STREAMS = [{"@type": "streams", "statementText": "show streams;", "streams": [{"type": "STREAM", "name": "ORDERS", "topic": "orders", "keyFormat": "KAFKA", "valueFormat": "JSON", "isWindowed": False}], "warnings": []}]
ROWS = [{"header": {"queryId": "q1", "schema": "`SHOP` STRING, `SIZE` INTEGER"}}, {"row": {"columns": ["O'Brien & Sons; a < b", 3]}}, {"finalMessage": "Limit Reached"}]


def use(product):
    broker = product.machine("broker", KAFKA, "sh", "-c", BROKER, options=("--user", "root"), env={
        "KAFKA_NODE_ID": "1", "KAFKA_PROCESS_ROLES": "broker,controller", "KAFKA_LISTENERS": "NAME://:9092,NUMBER://:9094,CONTROLLER://:9093", "KAFKA_CONTROLLER_LISTENER_NAMES": "CONTROLLER",
        "KAFKA_INTER_BROKER_LISTENER_NAME": "NAME", "KAFKA_LISTENER_SECURITY_PROTOCOL_MAP": "NAME:PLAINTEXT,NUMBER:PLAINTEXT,CONTROLLER:PLAINTEXT", "KAFKA_CONTROLLER_QUORUM_VOTERS": "1@localhost:9093",
        "KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR": "1", "KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR": "1", "KAFKA_TRANSACTION_STATE_LOG_MIN_ISR": "1", "KAFKA_GROUP_INITIAL_REBALANCE_DELAY_MS": "0",
        "KAFKA_AUTHORIZER_CLASS_NAME": "org.apache.kafka.metadata.authorizer.StandardAuthorizer", "KAFKA_ALLOW_EVERYONE_IF_NO_ACL_FOUND": "true"})
    says = lambda what: json.dumps(what).replace("\\", "\\\\")  # nginx takes one away
    schema = json.dumps(ORDER)
    latest = says({"subject": "orders-value", "version": 1, "id": 1, "schema": schema, "schemaType": "AVRO"})
    registry = product.site("registry", {"= /": "{}", "= /subjects": '["orders-value"]', "= /subjects/orders-value/versions": "[1]", "= /subjects/orders-value/versions/latest": latest, "= /subjects/orders-value/versions/1": latest,
                                         "= /schemas/ids/1": says({"schema": schema}), "/config": '{"compatibilityLevel": "BACKWARD"}', "/compatibility": '{"is_compatible": true}'})
    product.site("ksql", {"/ksql": json.dumps(STREAMS), "/query": json.dumps(ROWS), "/info": '{"KsqlServerInfo": {"version": "0.29.0"}}'})
    product.within("broker", "/opt/kafka/bin/kafka-topics.sh", "--bootstrap-server", "localhost:9092", "--create", "--if-not-exists", "--topic", "news")
    product.machine("connect", KAFKA, "sh", "-c", CONNECT, options=("--user", "root"))
    product.start("ghcr.io/kafbat/kafka-ui:v1.5.1", 8080, java="JAVA_OPTS", ready="/actuator/health", env={
        "AUTH_TYPE": "LOGIN_FORM", "SPRING_SECURITY_USER_NAME": "ann", "SPRING_SECURITY_USER_PASSWORD": "it's <b>; 50% off", "DYNAMIC_CONFIG_ENABLED": "true",
        "KAFKA_CLUSTERS_0_NAME": "Shop", "KAFKA_CLUSTERS_0_BOOTSTRAPSERVERS": "broker.kafkaui.example:9092", "KAFKA_CLUSTERS_0_SCHEMAREGISTRY": "http://registry.kafkaui.example",
        "KAFKA_CLUSTERS_0_KSQLDBSERVER": "http://ksql.kafkaui.example", "KAFKA_CLUSTERS_0_KAFKACONNECT_0_NAME": "files", "KAFKA_CLUSTERS_0_KAFKACONNECT_0_ADDRESS": "http://connect.kafkaui.example:8083"})
    shop = "/api/clusters/Shop"

    product.does("lets its user in, who mistypes the password first, and shows the cluster")
    product.user().get("/api/clusters", expect=(302, 401))
    product.user().post("/login", form={"username": "ann", "password": "wrong"}, expect=302)

    def comes():
        user = product.user()
        user.post("/login", form={"username": "ann", "password": "it's <b>; 50% off"}, expect=302)
        return user

    ann = comes()
    ann.get("/api/authorization", says='"username":"ann"')

    def until(path, *says, user=None, seconds=60, **more):
        """Asks again until the answer has all of this. The pages show what was collected a moment before."""
        end = time.time() + seconds
        while not all(word in (said := (user or ann).get(path, **more).text) for word in says):
            assert time.time() < end, said[:2000]
            time.sleep(1)
        return said

    until("/api/clusters", '"status":"ONLINE"')
    for page in "brokers", "brokers/1/configs", "brokers/logdirs", "metrics", "stats", "brokers/1/metrics", "graphs":
        ann.get(f"{shop}/{page}")
    ann.get("/", says="<html")

    product.does("makes topics, changes them, and searches")
    for name, more in {"orders": {"cleanup.policy": "delete", "retention.ms": "3600000"}, "O.Brien_tea-pots": {"max.message.bytes": "20000"}}.items():
        ann.post(f"{shop}/topics", data={"name": name, "partitions": 2, "replicationFactor": 1, "configs": more}, says=name)
    ann.post(f"{shop}/topics", data={"name": "O'Brien; a < b", "partitions": 1, "replicationFactor": 1}, expect=400)
    ann.ask("PATCH", f"{shop}/topics/orders", data={"configs": {"retention.ms": "7200000"}})
    ann.ask("PATCH", f"{shop}/topics/orders/partitions", data={"totalPartitionsCount": 3})
    until(f"{shop}/topics/orders/config", '"7200000"')
    ann.post(f"{shop}/topics/orders/clone?newTopicName=orders.copy", data={})
    until(f"{shop}/topics?page=1&perPage=25&search=" + urllib.parse.quote("order") + "&orderBy=MESSAGES_COUNT&sortOrder=DESC&showInternal=true", "orders.copy")
    ann.get(f"{shop}/topics?search=" + urllib.parse.quote("O'Brien & Sons; a < b"), says='"topics":[]')
    until(f"{shop}/topics/csv?fts=true&search=tea", "O.Brien_tea-pots")

    product.does("sends messages of three kinds, and reads them again")
    send = lambda topic, value, key="", kind="String", **headers: ann.post(f"{shop}/topics/{topic}/messages", data={"partition": 0, "key": key, "value": value, "headers": headers, "keySerde": "String", "valueSerde": kind})
    texts = ["50% off; today only", "SELECT the best <b>tea</b> -- it's in ../ or C:\\Program Files\\x", "${name} and {{name}} and a < b"]
    for number, text in enumerate(texts):
        send("orders", json.dumps({"shop": "O'Brien & Sons" if number else "Fry's", "size": number + 2, "text": text}), key=f"it's {number}", shop="O'Brien & Sons; a < b", kind_of="tea")
    send("orders", json.dumps({"shop": "O'Brien & Sons; a < b", "size": 7}), key="avro", kind="SchemaRegistry")
    send("O.Brien_tea-pots", "only a text; it's 50% off")
    ann.get(f"{shop}/topics/orders/serdes?use=DESERIALIZE", says="SchemaRegistry")
    read = lambda **ask: ann.get(f"{shop}/topics/orders/messages/v2?" + urllib.parse.urlencode({"mode": "EARLIEST", "limit": 100, "keySerde": "String", **ask})).text
    said = read(valueSerde="String")
    for text in "today only", "C:\\\\\\\\Program Files", "${name}", "it's 2":
        assert text in said, said[:3000]
    said = read(valueSerde="SchemaRegistry")
    assert "O'Brien & Sons; a < b" in said and "7" in said, said[:3000]
    said = read(valueSerde="String", stringFilter="it's in ../")
    assert "it's 1" in said and "it's 2" not in said, said[:3000]

    product.does("finds messages with expressions, which it tries first")
    each = 'record.value.size > 2 && record.headers["shop"].contains("O\'Brien") && !(record.value.text.matches("^50% off.*"))'
    ann.put("/api/smartfilters/testexecutions", data={"filterCode": each, "key": "it's 1", "value": '{"size": 3, "text": "a < b"}', "headers": {"shop": "O'Brien & Sons"}, "partition": 0, "offset": 1, "timestampMs": 1790000000000}, says='"result":true')
    ann.put("/api/smartfilters/testexecutions", data={"filterCode": "record.value.size >", "value": "{}", "headers": {}, "partition": 0, "offset": 1, "timestampMs": 1}, says="error")
    number = ann.post(f"{shop}/topics/orders/smartfilters", data={"filterCode": each}).json()["id"]
    said = read(valueSerde="String", smartFilterId=number)
    assert "it's 1" in said and "it's 2" in said and "it's 0" not in said, said[:3000]
    number = ann.post(f"{shop}/topics/orders/smartfilters", data={"filterCode": "has(record.keyAsText) && record.keyAsText.startsWith(\"it's\") && string(record.offset) in ['0', '1'] && size(record.valueAsText) < 60"}).json()["id"]
    assert "it's 0" in (said := read(valueSerde="String", smartFilterId=number)) and "it's 2" not in said, said[:3000]
    ann.post(f"{shop}/topics/orders/analysis")
    until(f"{shop}/topics/orders/analysis", '"result"', "totalMsgs")

    product.does("looks at what a message has to look like, and changes it")
    ann.get(f"{shop}/schemas?page=1&perPage=25&search=order", says="orders-value")
    ann.get(f"{shop}/schemas/orders-value/latest", says="example.shop")
    more = json.dumps({**ORDER, "fields": [*ORDER["fields"], {"name": "note", "type": ["null", "string"], "default": None, "doc": "it's 50% off; {{name}}"}]})
    ann.post(f"{shop}/schemas/orders-value/check", data={"subject": "orders-value", "schema": more, "schemaType": "AVRO"}, says="true")
    ann.get(f"{shop}/schemas/orders-value/versions", says="orders-value")

    product.does("sees who reads, and lets them read again")
    product.within("broker", "sh", "-c", """/opt/kafka/bin/kafka-console-consumer.sh --bootstrap-server localhost:9092 --topic orders --group "o'brien-reads" --from-beginning --timeout-ms 6000; true""")
    group = urllib.parse.quote("o'brien-reads")
    until(f"{shop}/consumer-groups/paged?page=1&perPage=25&search={urllib.parse.quote(chr(39))}brien&orderBy=NAME&sortOrder=ASC", "o'brien-reads")
    until(f"{shop}/consumer-groups/{group}", '"consumerLag":0')
    ann.post(f"{shop}/consumer-groups/{group}/offsets", data={"topic": "orders", "resetType": "OFFSET", "partitions": [0], "partitionsOffsets": [{"partition": 0, "offset": 1}]})
    until(f"{shop}/consumer-groups/{group}", '"currentOffset":1')
    ann.ask("DELETE", f"{shop}/consumer-groups/{group}")

    product.does("lets a connector read a file into a topic")
    until(f"{shop}/connects/files/plugins", "FileStreamSourceConnector", seconds=90)
    source = {"name": "news of O'Brien", "connector.class": "org.apache.kafka.connect.file.FileStreamSourceConnector", "tasks.max": "1", "file": "/tmp/news.txt", "topic": "news"}
    ann.put(f"{shop}/connects/files/plugins/{source['connector.class']}/config/validate", data=source, says='"errorCount":0')
    ann.post(f"{shop}/connects/files/connectors", data={"name": source["name"], "config": source}, says="FileStreamSource")
    where = f"{shop}/connects/files/connectors/{urllib.parse.quote(source['name'])}"
    until(where, "RUNNING")
    until(f"{shop}/topics/news/messages/v2?mode=EARLIEST&limit=10&keySerde=String&valueSerde=String", "50% off; today only", "O'Brien & Sons; a < b")
    ann.put(f"{where}/config", data={**source, "batch.size": "20"}, says="batch.size")
    for action, becomes in {"PAUSE": "PAUSED", "RESUME": "RUNNING", "RESTART": "RUNNING"}.items():
        ann.post(f"{where}/action/{action}")
        until(where, becomes)
    ann.get(f"{where}/tasks", says="FileStreamSource")
    ann.get(f"{shop}/connectors?search=brien", says="news")
    ann.ask("DELETE", where)

    product.does("asks in KSQL")
    for ask, says in {"SHOW STREAMS;": "ORDERS", "SELECT shop, size FROM orders WHERE shop LIKE 'O''Brien%' AND size > 2 EMIT CHANGES LIMIT 1;": "O'Brien & Sons; a < b"}.items():
        pipe = ann.post(f"{shop}/ksql/v2", data={"ksql": ask, "streamsProperties": {"auto.offset.reset": "earliest"}}).json()["pipeId"]
        ann.get(f"{shop}/ksql/response?pipeId={pipe}", says=says)
    ann.get(f"{shop}/ksql/streams", says="ORDERS")

    product.does("says who may do what")
    ann.post(f"{shop}/acls", data={"resourceType": "TOPIC", "resourceName": "orders", "namePatternType": "LITERAL", "principal": "User:o'brien & sons", "host": "*", "operation": "READ", "permission": "ALLOW"})
    ann.post(f"{shop}/acls/consumer", data={"principal": "User:fry", "host": "10.213.0.1", "consumerGroupsPrefix": "shop-", "topics": ["orders"]})
    until(f"{shop}/acls?search=brien", "o'brien & sons")
    ann.get(f"{shop}/acls/csv", says="User:fry")
    lines = ["Principal,ResourceType,PatternType,ResourceName,Operation,PermissionType,Host", "User:o'brien & sons,TOPIC,LITERAL,orders,READ,ALLOW,*", "User:cups,TOPIC,PREFIXED,cup,READ,ALLOW,*"]
    ann.post(f"{shop}/acls/csv", data="\n".join(lines).encode(), headers={"Content-Type": "text/plain"})
    until(f"{shop}/acls", "User:cups")
    ann.post(f"{shop}/clientquotas", data={"user": "fry", "clientId": "pots & cups", "quotas": {"consumer_byte_rate": 100000}}, expect=(200, 201, 204))
    ann.put(f"{shop}/brokers/1/configs/log.cleaner.threads", data={"name": "log.cleaner.threads", "value": "2"})

    product.does("adds the same broker again by its number, with a certificate, after trying both ways")
    now = ann.get("/api/config").json()
    clusters = now["properties"]["kafka"]["clusters"]
    assert clusters[0]["name"] == "Shop", now
    stored = ann.post("/api/config/relatedfiles", files={"file": ("O'Brien & Sons (1).jks", "application/octet-stream", b"\xfe\xed\xfe\xed" + bytes(60))}).json()["location"]
    assert "Brien" in stored or stored, stored
    other = lambda name, server, by: {"name": name, "bootstrapServers": server, "schemaRegistry": f"http://{by}", "readOnly": True}
    asked = {"properties": {"kafka": {"clusters": [other("By name; a < b", "broker.kafkaui.example:9092", "registry.kafkaui.example"), other("By number", f"{broker}:9094", f"{registry}:80")]}}}
    said = ann.put("/api/config/validated", data=asked).json()
    assert all(kind["error"] is False for each in said["clusters"].values() for kind in (each["kafka"], each["schemaRegistry"])), said
    now["properties"]["kafka"]["clusters"] = clusters + asked["properties"]["kafka"]["clusters"]
    ann.put("/api/config", data={"config": now})
    time.sleep(3)
    product.wait("/actuator/health")
    ann = comes()
    until("/api/clusters", "By name; a < b", "By number", '"onlinePartitionCount"', user=ann)
    until("/api/clusters/By%20number/topics?search=order", "orders.copy", user=ann)

    product.does("tidies up and leaves")
    ann.ask("DELETE", f"{shop}/topics/orders.copy/messages")
    ann.ask("DELETE", f"{shop}/topics/orders.copy")
    ann.get("/logout", expect=(200, 302))
    ann.get("/api/clusters", expect=(302, 401))

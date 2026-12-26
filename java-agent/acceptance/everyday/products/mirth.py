"""Mirth Connect: channels that take messages of a shop and a clinic, change them by scripts and hand them on to other machines."""
import json
import re
import socket
import time
import urllib.parse
import uuid
from xml.sax.saxutils import escape

SHOP = "O'Brien & Sons"
WORDS = "It's a < b, 50% off; today only: ../x, C:\\Program Files\\x, ${nobody}, <b>bold</b>. Select what you want from it."
VERSION = "4.5.2"
MODEL, PLUGINS = "com.mirth.connect.connectors.", "com.mirth.connect.plugins."


class Xml(str):
    """Something that is XML already."""


def xml(name, inside="", kind=""):
    """An element as the Administrator, the Java program that belongs to Mirth, writes it: with a value, or with a dict of more elements. Those without a name are written as they are."""
    if isinstance(inside, dict):
        content, marks = "".join(xml(key, value) for key, value in inside.items()), f' version="{VERSION}"'
    else:
        content, marks = inside if isinstance(inside, Xml) else escape(str(inside).lower() if isinstance(inside, bool) else str(inside)), ""
    if kind:
        marks = f' class="{kind}"{marks}'
    return Xml(f"<{name}{marks}>{content}</{name}>" if name else content)


LIBRARIES = xml("resourceIds", Xml("<entry><string>Default Resource</string><string>[Default Resource]</string></entry>"), "linked-hash-map")
COMES = {"responseVariable": "None", "respondAfterProcessing": True, "processBatch": False, "firstResponse": False, "processingThreads": 1, "": LIBRARIES, "queueBufferSize": 1000}
GOES = {"queueEnabled": False, "sendFirst": False, "retryIntervalMillis": 10000, "regenerateTemplate": False, "retryCount": 0, "rotate": False, "includeFilterTransformer": False, "threadCount": 1, "threadAssignmentVariable": "",
        "validateResponse": False, "": LIBRARIES, "queueBufferSize": 1000, "reattachAttachments": True}
OFTEN = {"pollingType": "INTERVAL", "pollOnStart": True, "pollingFrequency": 2000, "pollingHour": 0, "pollingMinute": 0, "cronJobs": "", "pollConnectorPropertiesAdvanced": {
    "weekly": True, "inactiveDays": Xml("<boolean>false</boolean>" * 8), "dayOfMonth": 1, "allDay": True, "startingHour": 8, "startingMinute": 0, "endingHour": 17, "endingMinute": 0}}
PICTURES = "application/.*(?<!json|xml)$|image/.*|video/.*|audio/.*"


def named(**parameters):
    """What an HTTP sender adds to each request: one header, and these parameters, which it encodes."""
    lists = {"headers": {"X-Shop": SHOP}, "parameters": parameters}
    return {"": Xml("".join(xml(tag, Xml("".join(xml("entry", Xml(xml("string", key) + xml("list", xml("string", value)))) for key, value in values.items())), "linked-hash-map") for tag, values in lists.items()))}


FRAME = xml("transmissionModeProperties", Xml("<pluginPointName>MLLP</pluginPointName><startOfMessageBytes>0B</startOfMessageBytes><endOfMessageBytes>1C0D</endOfMessageBytes>"), "com.mirth.connect.model.transmission.framemode.FrameModeProperties")
# What each kind of connector is called in the program, and its settings when nobody changes any.
KINDS = {
    "HTTP Listener": ("http.HttpReceiver", {
        "xmlBody": False, "parseMultipart": True, "includeMetadata": False, "binaryMimeTypes": PICTURES, "binaryMimeTypesRegex": True, "responseContentType": "text/plain", "responseDataTypeBinary": False, "responseStatusCode": "",
        "": xml("responseHeaders", "", "linked-hash-map"), "responseHeadersVariable": "", "useResponseHeadersVariable": False, "charset": "UTF-8", "contextPath": "", "timeout": 30000, "staticResources": ""}),
    "TCP Listener": ("tcp.TcpReceiver", {
        "": FRAME, "serverMode": True, "remoteAddress": "", "remotePort": "", "overrideLocalBinding": False, "reconnectInterval": 5000, "receiveTimeout": 0, "bufferSize": 65536, "maxConnections": 10, "keepConnectionOpen": True,
        "dataTypeBinary": False, "charsetEncoding": "UTF-8", "respondOnNewConnection": 0, "responseAddress": "", "responsePort": ""}),
    "Database Reader": ("jdbc.DatabaseReceiver", {
        "driver": "org.postgresql.Driver", "url": "", "username": "shop", "password": "sh0p", "select": "", "update": "", "useScript": False, "aggregateResults": False, "cacheResults": True, "keepConnectionOpen": True, "updateMode": 3,
        "retryCount": 3, "retryInterval": 10000, "fetchSize": 1000, "encoding": "DEFAULT_ENCODING"}),
    "HTTP Sender": ("http.HttpDispatcher", {
        "host": "", "useProxyServer": False, "proxyAddress": "", "proxyPort": "", "method": "post", **named(),
        "useHeadersVariable": False, "headersVariable": "", "useParametersVariable": False, "parametersVariable": "", "responseXmlBody": False, "responseParseMultipart": True, "responseIncludeMetadata": False, "responseBinaryMimeTypes": PICTURES,
        "responseBinaryMimeTypesRegex": True, "multipart": False, "useAuthentication": False, "authenticationType": "Basic", "usePreemptiveAuthentication": False, "username": "", "password": "", "content": "", "contentType": "application/json",
        "dataTypeBinary": False, "charset": "UTF-8", "socketTimeout": 30000}),
    "File Writer": ("file.FileDispatcher", {
        "scheme": "FILE", "host": "/opt/connect/appdata/orders", "outputPattern": "", "anonymous": True, "username": "anonymous", "password": "anonymous", "timeout": 10000, "keepConnectionOpen": True, "maxIdleTime": 0, "secure": True, "passive": True,
        "validateConnection": True, "outputAppend": True, "errorOnExists": False, "temporary": False, "binary": False, "charsetEncoding": "UTF-8", "template": ""}),
    "Database Writer": ("jdbc.DatabaseDispatcher", {"driver": "org.postgresql.Driver", "url": "", "username": "shop", "password": "sh0p", "query": "", "useScript": False}),
    "JavaScript Writer": ("js.JavaScriptDispatcher", {"script": ""}),
    "SMTP Sender": ("smtp.SmtpDispatcher", {
        "smtpHost": "", "smtpPort": 25, "overrideLocalBinding": False, "localAddress": "0.0.0.0", "localPort": 0, "timeout": 5000, "encryption": "none", "authentication": False, "username": "", "password": "", "to": "bob@shop.example",
        "from": "mirth@shop.example", "cc": "", "bcc": "", "replyTo": "", "": xml("headers", "", "linked-hash-map"), "headersVariable": "", "isUseHeadersVariable": False, "subject": "", "charsetEncoding": "UTF-8", "html": True, "body": "",
        "attachments": "", "attachmentsVariable": "", "isUseAttachmentsVariable": False}),
}
# How the messages of a channel are written.
LANGUAGES = {
    "RAW": ("raw.Raw", "JavaScript", {}),
    "HL7V2": ("hl7v2.HL7v2", "MSH_Segment", {
        "serializationProperties": {"handleRepetitions": True, "handleSubcomponents": True, "useStrictParser": False, "useStrictValidation": False, "stripNamespaces": False, "segmentDelimiter": "\\r", "convertLineBreaks": True},
        "deserializationProperties": {"useStrictParser": False, "useStrictValidation": False, "segmentDelimiter": "\\r"},
        "responseGenerationProperties": {"segmentDelimiter": "\\r", "successfulACKCode": "AA", "successfulACKMessage": "", "errorACKCode": "AE", "errorACKMessage": "An Error Occurred Processing Message.", "rejectedACKCode": "AR",
                                         "rejectedACKMessage": "Message Rejected.", "msh15ACKAccept": False, "dateFormat": "yyyyMMddHHmmss.SSS"},
        "responseValidationProperties": {"successfulACKCode": "AA,CA", "errorACKCode": "AE,CE", "rejectedACKCode": "AR,CR", "validateMessageControlId": True, "originalMessageControlId": "Destination_Encoded", "originalIdMapVariable": ""}})}


def settings(kind, port=0, answers="None", **more):
    """The name of a connector's settings, and all of them."""
    name, own = KINDS[kind]
    first = {"listenerConnectorProperties": {"host": "0.0.0.0", "port": port}} if port else {"pollConnectorProperties": OFTEN} if kind == "Database Reader" else {}
    ends = {"sourceConnectorProperties": {**COMES, "responseVariable": answers}} if name.endswith("Receiver") else {"destinationConnectorProperties": GOES}
    return f"{MODEL}{name}Properties", {**first, **ends, **own, **more}


def transformer(tag, steps, speaks):
    name, splits, parts = LANGUAGES[speaks]
    name = f"{PLUGINS}datatypes.{name}"
    inside = "".join(xml(key, value, f"{name}{key[0].upper()}{key[1:]}") for key, value in parts.items()) + xml("batchProperties", {"splitType": splits, "batchScript": ""}, f"{name}BatchProperties")
    ends = "".join(xml(end, {"": Xml(inside)}, f"{name}DataTypeProperties") for end in ("inboundProperties", "outboundProperties"))
    return xml(tag, {"elements": Xml(steps), "inboundDataType": speaks, "outboundDataType": speaks, "": Xml(ends)})


def connector(number, name, kind, filters="", changes="", values=None, speaks="RAW", **more):
    """One end of a channel, with a script that lets a message pass, one that changes it, and names for parts of it."""
    steps = [xml(f"{PLUGINS}javascriptstep.JavaScriptStep", {"name": f"It's for {SHOP}", "sequenceNumber": 0, "enabled": True, "script": changes})] if changes else []
    for variable, mapping in (values or {}).items():
        steps.append(xml(f"{PLUGINS}mapper.MapperStep", {"name": variable, "sequenceNumber": len(steps), "enabled": True, "variable": variable, "mapping": mapping, "defaultValue": "'none'", "replacements": "", "scope": "CHANNEL"}))
    rules = xml(f"{PLUGINS}javascriptrule.JavaScriptRule", {"name": "Is it for us?", "sequenceNumber": 0, "enabled": True, "script": filters}) if filters else ""
    name_of, whole = settings(kind, **more)
    inside = xml("properties", whole, name_of) + transformer("transformer", "".join(steps), speaks) + (transformer("responseTransformer", "", speaks) if number else "") + xml("filter", {"elements": Xml(rules)})
    return {"metaDataId": number, "name": name, "": Xml(inside), "transportName": kind, "mode": "DESTINATION" if number else "SOURCE", "enabled": True, "waitForPrevious": True}


def channel(name, source, *destinations, after="return;", starts="return;"):
    return xml("channel", {
        "id": uuid.uuid4(), "nextMetaDataId": len(destinations) + 1, "name": name, "description": WORDS, "revision": 0, "sourceConnector": source, "destinationConnectors": Xml("".join(xml("connector", each) for each in destinations)),
        "preprocessingScript": "return message;", "postprocessingScript": after, "deployScript": starts, "undeployScript": "return;", "properties": {
            "clearGlobalChannelMap": True, "messageStorageMode": "DEVELOPMENT", "encryptData": False, "encryptAttachments": False, "encryptCustomMetaData": False, "removeContentOnCompletion": False, "removeOnlyFilteredOnCompletion": False,
            "removeAttachmentsOnCompletion": False, "initialState": "STARTED", "storeAttachments": True, "metaDataColumns": "", "attachmentProperties": {"type": "None", "properties": ""}, "": LIBRARIES}})


def pairs(values):
    return xml("map", Xml("".join(xml("entry", Xml(xml("string", key) + (value if isinstance(value, Xml) else xml("string", value)))) for key, value in values.items())))


GREET = """/** Says hello.
    It's for every channel. */
function greet(name) {
  var words = String(name).split(/\\s+/);  // a < b
  return "It's " + words.join(' ') + '; 50% off';
}"""
IS_ORDER = """var order = JSON.parse(msg);  // it's one of ours
return order.size > 0 && order.name != '';"""
PRICE = """// It's the price of all: a < b
var order = JSON.parse(msg);
var shop = DatabaseConnectionFactory.createDatabaseConnection('org.postgresql.Driver', configurationMap.get('shop.url'), 'shop', 'sh0p');
try {
  var found = shop.executeCachedQuery("select price from goods where name = '" + order.what.replace(/'/g, "''") + "'");
  channelMap.put('price', String(found.next() ? found.getInt('price') * order.size : 0));
} finally {
  shop.close();
}
channelMap.put('greeting', greet(order.name));
channelMap.put('number', UUIDGenerator.getUUID());
logger.info("It's from " + order.name + "; 50% off");"""
LABEL = """// Ask the machine that prints the labels, and this one what year it is
var order = JSON.parse(connectorMessage.getRawData());
var there = new java.net.URL('http://' + configurationMap.get('shop.number') + '/label?size=' + order.size).openStream();
var said = JSON.parse(new java.util.Scanner(there, 'UTF-8').useDelimiter('\\\\A').next());
var asked = java.lang.Runtime.getRuntime().exec(['date', '+%Y']);
var year = String(new java.util.Scanner(asked.getInputStream()).next());
FileUtil.write('/opt/connect/appdata/orders/last.txt', true, "It's " + year + ': ' + said.says + '\\n');
return new Response(SENT, JSON.stringify({says: said.says, year: year, price: Number($('price'))}), "It's " + year);"""
COUNT = """var times = globalMap.get('times') || 0;
globalMap.put('times', times + 1);
return;"""
PATIENT = """// Doctors want the name in capitals; it's shorter
msg['PID']['PID.5']['PID.5.1'] = msg['PID']['PID.5']['PID.5.1'].toString().toUpperCase();
for each (var note in msg..OBX) { channelMap.put('note', note['OBX.5']['OBX.5.1'].toString()); }"""
KEEP = """var shop = DatabaseConnectionFactory.createDatabaseConnection('org.postgresql.Driver', configurationMap.get('shop.url'), 'shop', 'sh0p');
var values = new java.util.ArrayList();
values.add($('patient'));
values.add($('note'));
shop.executeUpdate('insert into notes (name, note) values (?, ?)', values);
shop.close();"""
MESSAGE = "MSH|^~\\&|LAB|Tea Clinic|SHOP|X|20261226||ORU^R01|A17|P|2.3\rPID|1||17||O'Brien^Ann||19700101|F|||1 O'Connell St; 2nd floor\rOBX|1|TX|N^Note||It's a < b, 50% off; today only||||||F\r"


def use(product):
    shop = product.site("shop", {"/orders": '{"state": "heard"}', "/label": '{"says": "printed; a < b"}', "/clinic": "{}"})
    letters = product.mail("mail")
    product.machine("database", "postgres:18-alpine", env={"POSTGRES_USER": "shop", "POSTGRES_PASSWORD": "sh0p"})
    product.within("database", "psql", "-h", "127.0.0.1", "-U", "shop", "-c", "create table goods (name text, price int); insert into goods values ('Green tea; it''s hot', 7), ('a < b', 3); "
                   "create table orders (id serial primary key, name text, what text, price int, seen boolean default false); create table notes (name text, note text)")
    product.start("nextgenhealthcare/connect:4.5.2", 8443, scheme="https", ready="/api/server/version", status=400)
    host = urllib.parse.urlsplit(product.base).hostname
    database = "jdbc:postgresql://database.mirth.example:5432/shop"
    written, plain, done = {"Content-Type": "application/xml", "Accept": "application/xml, text/plain"}, {"Content-Type": "text/plain"}, (200, 204)

    def comes(name, password, says="SUCCESS"):
        user = product.program(X_Requested_With="OpenAPI")
        user.post("/api/users/_login", form={"username": name, "password": password}, says=f"<status>{says}</status>", expect=(200, 401))
        return user

    def tells(user, path, document, method="POST", **more):
        return user.ask(method, f"/api{path}", data=document.encode(), headers=written, **more)

    product.does("lets its administrator in, who mistypes the password first, and lets somebody else in")
    comes("admin", "wrong", "FAIL")
    ann = comes("admin", "admin")
    ann.put("/api/users/1/password", data=b"Green-cups-2026", headers=plain)
    ann.post("/api/users/_logout", expect=done)
    ann = comes("admin", "Green-cups-2026")
    person = {"username": "bob", "email": "bob@shop.example", "firstName": "Bob", "lastName": "O'Brien", "organization": SHOP, "description": WORDS}
    tells(ann, "/users", xml("user", Xml("".join(xml(key, value) for key, value in person.items()))))
    bob = re.search(r"<id>(\d+)", ann.get("/api/users/bob", headers=written).text)[1]
    ann.put(f"/api/users/{bob}/password", data=b"Greener; it's 2027", headers=plain)

    product.does("sets up mail, values and a function for all channels, and a folder for libraries")
    for place in ("mail.mirth.example", letters):
        names = {"port": 25, "encryption": "none", "host": place, "timeout": 5000, "authentication": "false", "username": "", "password": "", "toAddress": "bob@shop.example", "fromAddress": "mirth@shop.example"}
        tells(ann, "/server/_testEmail", xml("properties", Xml("".join(f'<property name="{key}">{value}</property>' for key, value in names.items()))), says="SUCCESS")
    more = xml("environmentName", "Shop; it's ours") + xml("serverName", SHOP) + xml("smtpHost", "mail.mirth.example") + xml("smtpPort", 25) + xml("smtpFrom", "mirth@shop.example")
    tells(ann, "/server/settings", ann.get("/api/server/settings", headers=written).text.replace("<serverSettings>", f"<serverSettings>{more}"), "PUT")
    values = {"shop.url": database, "shop.number": shop, "note": WORDS}
    tells(ann, "/server/configurationMap", pairs({key: xml("com.mirth.connect.util.ConfigurationProperty", Xml(xml("value", value) + xml("comment", WORDS))) for key, value in values.items()}), "PUT")
    # Findings 118 to 120: once the agent refused scripts behind an odd apostrophe in the XML, one that begins like Mirth's own line, and what somebody types into a mapper.
    tells(ann, "/server/globalScripts", pairs({"Deploy": "// It's once for all\nglobalMap.put('since', new Date().getFullYear());\nreturn;", "Undeploy": "return;", "Preprocessor": "return message;", "Postprocessor": COUNT}), "PUT")
    everywhere = xml("contextSet", xml("delegate", Xml("".join(xml("contextType", each) for each in ("SOURCE_FILTER_TRANSFORMER", "DESTINATION_FILTER_TRANSFORMER")))))
    # Finding 128: the agent refuses the channel below that uses this, because Mirth leaves the comment out, and that has an odd apostrophe.
    template = xml("codeTemplate", {"id": uuid.uuid4(), "name": "greet", "revision": 1, "": Xml(everywhere + xml("properties", Xml(xml("type", "FUNCTION") + xml("code", GREET)), "com.mirth.connect.model.codetemplates.BasicCodeTemplateProperties"))})
    library = xml("codeTemplateLibrary", {"id": uuid.uuid4(), "name": f"Words of {SHOP}", "revision": 1, "description": WORDS, "includeNewChannels": True, "enabledChannelIds": "", "disabledChannelIds": "", "codeTemplates": template})
    tells(ann, f"/codeTemplates/{re.search('<id>(.*?)</id>', template)[1]}", template, "PUT")
    tells(ann, "/codeTemplateLibraries", xml("list", library), "PUT")
    folders = ann.get("/api/server/resources", headers=written).text
    second = re.search(r"<com\..*</com\.[\w.]+>", folders, re.S)[0].replace("Default Resource", "ours").replace("custom-lib<", "custom-lib/ours<")
    tells(ann, "/server/resources", folders.replace("</list>", second + "</list>"), "PUT")
    ann.post("/api/server/resources/ours/_reload", expect=done)

    product.does("tries the machines that a new channel shall talk to")
    first = {"channelId": str(uuid.uuid4()), "channelName": f"Orders of {SHOP}"}
    asked = urllib.parse.urlencode(first)

    def tries(path, kind, **more):
        name, whole = settings(kind, **more)
        tells(ann, f"/connectors/{path}?{asked}", xml(name, whole), says="SUCCESS")

    for place in ("shop.mirth.example", shop):
        tries("http/_testConnection", "HTTP Sender", host=f"http://{place}/orders?name=x", content="{}")
    tries("smtp/_sendTestEmail", "SMTP Sender", smtpHost=letters, subject="It's a try", body=WORDS)
    tries("file/_testWrite", "File Writer", host="/opt/connect/appdata", outputPattern="${number}.txt")
    more = {**first, "driver": "org.postgresql.Driver", "url": database, "username": "shop", "password": "sh0p", "tableNamePattern": "%", "selectLimit": "SELECT * FROM ? LIMIT 1"}
    ann.post("/api/connectors/jdbc/_getTables?" + urllib.parse.urlencode(more), headers=written, says="goods")

    def starts(document, *paths):
        """Saves a channel and lets it run."""
        number = re.search("<id>(.*?)</id>", document)[1]
        tells(ann, "/channels", document, says="true")
        ann.post(f"/api/channels/{number}/_deploy?returnErrors=true", expect=done)
        return number

    product.does("makes a channel for orders, with scripts, a query, a letter and a file for each")
    orders = starts(channel(
        f"Orders of {SHOP}", connector(0, "sourceConnector", "HTTP Listener", IS_ORDER, PRICE, {"name": "JSON.parse(msg).name", "what": "JSON.parse(msg).what"}, port=8081, answers="d4"),
        connector(1, "Tell the shop; it's near", "HTTP Sender", host="http://shop.mirth.example/orders", **named(name="${name}", what="${what}"), content='{"greeting": "${greeting}", "price": ${price}}'),
        connector(2, "Keep it", "Database Writer", url=database, query="insert into orders (name, what, price)\nvalues (${name}, ${what}, ${price}::int)  -- it's one of ours"),
        connector(3, "One file for each", "File Writer", outputPattern="${date.get('yyyy')} ${name}.txt", template="${greeting}\nIt's ${price}: a < b\n${message.rawData}\n"),
        connector(4, "Label", "JavaScript Writer", script=LABEL),
        connector(5, "Letter", "SMTP Sender", smtpHost=letters, subject="An order of ${name}; it's ${price}", body="<p>${greeting} &amp; a &lt; b</p>"),
        after=COUNT, starts="globalChannelMap.put('since', new Date().getTime());\nlogger.info(\"It's there\");\nreturn;"))

    def until(asks, says, seconds=60):
        """Waits until an answer holds this."""
        end = time.time() + seconds
        while says not in (now := asks()):
            assert time.time() < end, (says, now[-2000:])
            time.sleep(1)

    def file(name):
        return lambda: product.within("", "sh", "-c", f'cat "/opt/connect/appdata/orders/{name}" 2>/dev/null || true')

    def rows(query):
        return lambda: product.within("database", "psql", "-h", "127.0.0.1", "-U", "shop", "-Atc", query)

    product.does("takes orders from outside, for whoever sends them")
    shopper = product.program()
    shopper.base = f"http://{host}:8081"
    said = shopper.post("/", data={"name": SHOP, "what": "Green tea; it's hot", "size": 3, "note": WORDS})
    assert said.json()["price"] == 21 and said.json()["says"] == "printed; a < b", said.text
    shopper.post("/", data={"name": "Tea & Co. (new)", "what": "a < b", "size": 2})
    shopper.post("/", data={"name": "nothing", "what": "x' or 'a", "size": 0})
    product.hears("shop", "name=O%27Brien+%26+Sons")
    product.hears("mail", "Subject: An order of O'Brien & Sons; it's 21")
    until(rows("select name, what, price from orders order by id"), "O'Brien & Sons|Green tea; it's hot|21\nTea & Co. (new)|a < b|6")
    until(file(f"{time.gmtime().tm_year} {SHOP}.txt"), "It's 21: a < b")

    product.does("takes messages of a clinic by the protocol of clinics, and keeps them by a script")
    starts(channel("Clinic; it's near", connector(0, "sourceConnector", "TCP Listener", "return msg['MSH']['MSH.9']['MSH.9.1'].toString() == 'ORU';", PATIENT, {"patient": "msg['PID']['PID.5']['PID.5.1'].toString()"}, "HL7V2",
                                                  port=6661, answers="Auto-generate (After source transformer)"),
                   connector(1, "By script", "Database Writer", url=database, query=KEEP, useScript=True),
                   connector(2, "By number", "HTTP Sender", speaks="HL7V2", host=f"http://{shop}/clinic", contentType="text/plain", content="${message.encodedData}")))
    with socket.create_connection((host, 6661), timeout=60) as wire:
        wire.sendall(b"\x0b" + MESSAGE.encode() + b"\x1c\x0d")
        heard = b""
        while not heard.endswith(b"\x1c\x0d"):
            heard += wire.recv(4096)
        assert b"MSA|AA|A17" in heard, heard
    until(rows("select name, note from notes"), "O'BRIEN|It's a < b, 50% off; today only")
    product.hears("shop", "POST /clinic")

    product.does("reads the database by the clock")
    starts(channel("By the clock", connector(0, "sourceConnector", "Database Reader", url=database, select="SELECT id, name, what, price\nFROM orders\nWHERE seen = false AND price < 1000 -- it's new", update="UPDATE orders SET seen = true WHERE id = ${id}"),
                   connector(1, "List", "File Writer", outputPattern="list.txt", template="${message.encodedData}\n", changes="// it's a line for each\nchannelMap.put('line', new XML(msg)['name'].toString());")))
    ann.post("/api/channels/_redeployAll?returnErrors=true", expect=done)
    until(file("list.txt"), "Tea &amp; Co. (new)")
    until(rows("select count(*) from orders where not seen"), "0")

    product.does("lets somebody else look for a message, send one by hand and one once more")
    other = comes("bob", "Greener; it's 2027")
    other.get("/api/channels/statuses", headers=written, says="Clinic; it&apos;s near")
    query = urllib.parse.urlencode({"textSearch": "O'Brien", "includeContent": "true", "offset": 0, "limit": 20, "includedMetaDataId": 0})
    other.get(f"/api/channels/{orders}/messages?{query}", headers=written, says="50% off")
    other.get(f"/api/channels/{orders}/messages/count?" + urllib.parse.urlencode({"textSearch": "tea; it's", "status": "SENT"}), headers=written, says=">1<")
    other.post(f"/api/channels/{orders}/messages?" + "&".join(f"destinationMetaDataId={each}" for each in range(1, 6)), data=json.dumps({"name": "Bob O'Brien", "what": "Green tea; it's hot", "size": 1}).encode(), headers=plain)
    until(rows("select name, price from orders order by id"), "Bob O'Brien|7")
    other.post(f"/api/channels/{orders}/messages/1/_reprocess?replace=false&filterDestinations=true&metaDataId=2", expect=done)
    until(rows("select count(*) from orders where price = 21"), "2")
    other.get("/api/extensions/serverlog?fetchSize=50", headers=written, says="It&apos;s from O&apos;Brien &amp; Sons; 50% off")
    other.get("/api/events?limit=20&offset=0", headers=written, says="Deploy")

    product.does("gets a letter when something goes wrong")
    where = {"newChannelSource": True, "newChannelDestination": True, "enabledChannels": "", "disabledChannels": "", "partialChannels": ""}
    trigger = xml("trigger", {"alertChannels": where, "errorEventTypes": xml("errorEventType", "ANY"), "regex": ""}, "defaultTrigger")
    letter = xml("alertActionGroup", {"actions": xml("alertAction", {"protocol": "Email", "recipient": "bob@shop.example"}), "subject": "It's an error in ${channelName}", "template": "a < b: ${error}"})
    tells(ann, "/alerts", xml("alertModel", {"id": uuid.uuid4(), "name": "Errors; it's urgent", "enabled": True, "": trigger, "actionGroups": letter, "properties": ""}))
    shopper.post("/", data=b"it's no order", headers=plain, expect=(200, 500))
    product.hears("mail", "Subject: It's an error in Orders of O'Brien & Sons")

    product.does("takes everything away as one file, brings it back, and adds a plugin")
    whole = ann.get("/api/server/configuration", headers=written).text
    assert "It's the price of all" in whole.replace("&apos;", "'")
    tells(ann, "/server/configuration?deploy=true&overwriteConfigMap=true", whole, "PUT")
    assert shopper.post("/", data={"name": "Again", "what": "a < b", "size": 5}).json()["price"] == 15
    plugin = {"name": "Tea; it's ours", "author": SHOP, "pluginVersion": "1.0", "mirthVersion": VERSION, "url": "", "description": WORDS}
    about = f'<pluginMetaData path="tea">{"".join(xml(key, value) for key, value in plugin.items())}</pluginMetaData>'
    ann.post("/api/extensions/_install", files={"file": ("tea-1.0.zip", "application/zip", product.packed({"plugin.xml": about, "tea.txt": WORDS}, "tea/"))}, expect=done)
    other.post("/api/users/_logout", expect=done)
    other.get("/api/channels", expect=401)
    ann.post("/api/users/_logout", expect=done)

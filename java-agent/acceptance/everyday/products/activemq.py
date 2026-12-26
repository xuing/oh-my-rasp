"""ActiveMQ: passes messages from one program to another."""
import json
import re
import socket
import urllib.parse

IMAGE = "apache/activemq-classic:6.2.0"
TEXT = "O'Brien & Sons: a < b, 50% off; <order id=\"1\"/> ${name} -- today | only"
BROKER = "org.apache.activemq:brokerName=localhost,type=Broker"


class Stomp:
    """A program outside that speaks STOMP with the broker."""

    def __init__(self, base):
        self.line = socket.create_connection((urllib.parse.urlsplit(base).hostname, 61613), timeout=60)
        self.says("CONNECT", {"accept-version": "1.2", "host": "localhost", "login": "admin", "passcode": "admin"})
        self.hears("CONNECTED")

    def says(self, word, headers, body=""):
        self.line.sendall((word + "\n" + "".join(f"{name}:{value}\n" for name, value in headers.items()) + "\n" + body + "\0").encode())

    def hears(self, word):
        heard = b""
        while not heard.endswith((b"\0", b"\0\n")):
            heard += self.line.recv(4096)
        assert heard.decode().lstrip("\n").startswith(word), heard
        return heard.decode()


def use(product):
    other = product.machine("other", IMAGE)
    product.start(IMAGE, 8161, ready="/admin/", status=401)

    product.does("lets its administrator in, who mistypes the password first")
    product.user("admin:admim").get("/admin/", expect=401)
    admin = product.user("admin:admin")

    def fills(page, action, **values):
        """Sends a form of the console, with the word that is hidden in it."""
        word = re.search(r'name="secret" value="([^"]+)"', admin.get(f"/admin/{page}").text).group(1)
        return admin.post(f"/admin/{action}.action", form={"secret": word, **values}, expect=302)

    product.does("makes a queue in the console and sends a message")
    fills("queues.jsp", "createDestination", JMSDestinationType="queue", JMSDestination="shop.orders")
    fills("send.jsp", "sendMessage", JMSDestination="shop.orders", JMSDestinationType="queue", JMSCorrelationID="O'Brien; 1", JMSReplyTo="queue://shop.answers", JMSPriority="7", JMSType="order", JMSTimeToLive="", JMSXGroupID="",
          JMSXGroupSeq="", AMQ_SCHEDULED_DELAY="", AMQ_SCHEDULED_PERIOD="", AMQ_SCHEDULED_REPEAT="", AMQ_SCHEDULED_CRON="", JMSMessageCount="2", JMSMessageCountHeader="JMSXMessageCounter", JMSText=TEXT)
    admin.get("/admin/queues.jsp?QueueFilter=shop", says="shop.orders")
    first = re.search(r'message\.jsp\?id=([^&"]+)', admin.get("/admin/browse.jsp?JMSDestination=shop.orders").text).group(1)
    page = admin.get(f"/admin/message.jsp?id={first}&JMSDestination=shop.orders", says="50% off")
    word = re.search(r"secret=([0-9a-f-]+)", page.text).group(1)
    admin.get(f"/admin/moveMessage.action?destination=shop.old&JMSDestinationType=queue&messageId={first}&JMSDestination=shop.orders&secret={word}", expect=302)
    admin.get("/admin/browse.jsp?JMSDestination=shop.old", says="order")

    product.does("keeps what a subscriber misses")
    fills("topics.jsp", "createDestination", JMSDestinationType="topic", JMSDestination="shop.news")
    fills("subscribers.jsp", "createSubscriber", clientId="ann's desk", subscriberName="news", JMSDestination="shop.news", JMSDestinationType="topic", selector="price > 3 AND (name LIKE 'O''B%' OR name IS NULL) AND kind IN ('tea', 'pots')")
    admin.get("/admin/subscribers.jsp", says="LIKE")

    product.does("takes and gives messages over HTTP")
    program = product.program("admin:admin")
    program.post("/api/message/shop.http?type=queue&name=O%27Brien&price=5", form={"body": TEXT})
    program.get("/api/message/shop.http?type=queue&clientId=shop&readTimeout=5000&selector=price%20%3E%20%273%27%20OR%20name%20%3D%20%27O%27%27Brien%27", says="50% off")

    product.does("passes messages between programs that speak STOMP")
    shop = Stomp(product.base)
    shop.says("SUBSCRIBE", {"id": "1", "destination": "/queue/shop.stomp", "selector": "name = 'O''Brien' AND price > 3"})
    shop.says("SEND", {"destination": "/queue/shop.stomp", "name": "O'Brien", "price": "5", "page": f"http://{other}:8161/orders?id=1"}, TEXT)
    assert "50% off" in shop.hears("MESSAGE")

    # The protocol of Java programs, which names the classes of what it carries.
    product.does("passes messages between Java programs on somebody's own machine")
    product.machine("home", IMAGE, "infinity", options=("--network", "ohmyrasp-everyday-outside", "--entrypoint", "sleep"))
    product.within("home", "sh", "-c", "cat > /tmp/order.txt", stdin=TEXT.encode())
    way = ("--brokerUrl", f"tcp://{urllib.parse.urlsplit(product.base).hostname}:61616", "--user", "admin", "--password", "admin", "--destination", "queue://shop.java", "--messageCount", "3")
    product.within("home", "/opt/apache-activemq/bin/activemq", "producer", *way, "--payloadUrl", "file:/tmp/order.txt", seconds=1)
    first = re.search(r'message\.jsp\?id=([^&"]+)', admin.get("/admin/browse.jsp?JMSDestination=shop.java").text).group(1)
    admin.get(f"/admin/message.jsp?id={first}&JMSDestination=shop.java", says="50% off")
    heard = product.within("home", "/opt/apache-activemq/bin/activemq", "consumer", *way, seconds=1)
    assert "Consumed: 3 messages" in heard, heard[-1500:]

    product.does("answers its administrator's program about messages")

    def runs(operation, *arguments, mbean=BROKER):
        answer = admin.post("/api/jolokia/", data={"type": "exec", "mbean": mbean, "operation": operation, "arguments": arguments}).json()
        assert answer["status"] == 200, json.dumps(answer)[:600]
        return answer["value"]

    admin.get(f"/api/jolokia/read/{BROKER}/TotalMessageCount,Queues", says="shop.orders")
    queue = BROKER + ",destinationType=Queue,destinationName=shop.orders"
    runs("sendTextMessage(java.util.Map,java.lang.String,java.lang.String,java.lang.String)", {"name": "O'Brien & Sons", "price": "5"}, TEXT, "admin", "admin", mbean=queue)
    assert "50% off" in json.dumps(runs("browse(java.lang.String)", "name LIKE 'O''B%' AND JMSPriority >= 0", mbean=queue))
    assert runs("copyMatchingMessagesTo(java.lang.String,java.lang.String)", "name = 'O''Brien & Sons'", "shop.copies", mbean=queue) == 1

    product.does("passes messages on to the broker of another department")
    # She writes tcp://, and that is also what the agent calls a plain connection. She does not choose the protocol with it.
    for host in (other, "other.activemq.example"):
        name = runs("addNetworkConnector(java.lang.String)", f"static:(tcp://{host}:61616)?networkTTL=2&userName=admin&password=admin")
        for _ in range(30):
            if "networkBridge=" in (seen := admin.get("/api/jolokia/search/org.apache.activemq:connector=networkConnectors,*").text):
                break
            product.pause(1)
        else:
            raise AssertionError(f"no bridge to {host}: {seen[:600]}")
        runs("removeNetworkConnector(java.lang.String)", name)

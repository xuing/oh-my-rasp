"""RocketMQ: its dashboard shows a company's messages. The login is switched on, because its people come from another network."""
import time
from urllib.parse import urlencode

WORDS = "O'Brien & Sons: a < b in C:\\Program Files\\x; see ../notes, ${name} -- SELECT the best tea"


def login(product, name, password):
    user = product.user()

    def token():
        user.headers["X-XSRF-TOKEN"] = user.get("/rocketmq-dashboard/csrf-token").json()["data"]["token"]
    token()
    user.post("/login/login.do", data={"username": name, "password": password[:-1]}, says="Bad username or password")
    user.post("/login/login.do", data={"username": name, "password": password}, says=f'"loginUserName":"{name}"')
    token()
    return user


def use(product):
    small = {"JAVA_OPT_EXT": "-Xms512m -Xmx512m -Xmn256m"}
    names = product.machine("names", "apache/rocketmq:5.5.0", "sh", "mqnamesrv", env=small)
    product.machine("broker", "apache/rocketmq:5.5.0", "sh", "mqbroker", "-n", "names.rocketmq.example:9876", env=small)
    product.hears("broker", "boot success")
    product.start("apacherocketmq/rocketmq-dashboard:2.1.0", 8082, ready="/rocketmq-dashboard/csrf-token", env={"JAVA_OPTS": "-Drocketmq.namesrv.addr=names.rocketmq.example:9876", "ROCKETMQ_CONFIG_LOGINREQUIRED": "true"})

    product.does("lets its administrator in, who mistypes the password first")
    admin = login(product, "super", "admin")

    product.does("shows the machines, and what each is told to do")
    known = admin.get("/cluster/list.query", says="brokerAddrTable").json()["data"]["clusterInfo"]
    (broker, about), (cluster, _) = next(iter(known["brokerAddrTable"].items())), next(iter(known["clusterAddrTable"].items()))
    admin.get("/cluster/brokerConfig.query?" + urlencode({"brokerAddr": about["brokerAddrs"]["0"]}), says="serverSocketBacklog")
    admin.get("/ops/homePage.query", says="names.rocketmq.example")

    product.does("gets a topic and somebody who reads it")
    while '"status":0' not in admin.get("/topic/examineTopicConfig.query?topic=TBW102").text:
        product.pause(2)  # It looks for new brokers twice a minute.
    where = {"brokerNameList": [broker], "clusterNameList": [cluster]}
    admin.post("/topic/createOrUpdate.do", data={**where, "topicName": "goods", "writeQueueNums": 8, "readQueueNums": 8, "perm": 6, "order": False, "messageType": "NORMAL"}, says='"data":true')
    admin.post("/consumer/createOrUpdate.do", data={**where, "subscriptionGroupConfig": {"groupName": "shop", "consumeEnable": True, "consumeFromMinEnable": True, "consumeBroadcastEnable": True, "retryQueueNums": 1, "retryMaxTimes": 16, "brokerId": 0, "whichBrokerWhenConsumeSlowly": 1}}, says='"data":true')
    admin.get("/topic/list.query?skipSysProcess=true&skipRetryAndDlq=false", says="goods")
    for page in ("stats", "route", "queryConsumerByTopic", "examineTopicConfig"):
        admin.get(f"/topic/{page}.query?topic=goods", says='"status":0')
    admin.get("/consumer/groupList.query?skipSysGroup=false&address=", says="shop")

    product.does("sends a message, and finds it again")
    sent = admin.post("/topic/sendTopicMessage.do", data={"topic": "goods", "key": "O'Brien;1", "tag": "tea", "messageBody": WORDS, "traceEnabled": False}, says="SEND_OK").json()["data"]["msgId"]
    now = int(time.time() * 1000)
    admin.post("/message/queryMessagePageByTopic.query", data={"topic": "goods", "begin": now - 3_600_000, "end": now + 3_600_000, "pageNum": 1, "pageSize": 20, "taskId": ""}, says=sent)
    admin.get("/message/queryMessageByTopicAndKey.query?" + urlencode({"topic": "goods", "key": "O'Brien;1"}), says=sent)
    admin.get("/message/viewMessage.query?" + urlencode({"topic": "goods", "msgId": sent}), says="Program Files")

    product.does("asks another name server, which its administrator names by number")
    admin.post("/ops/addNameSvrAddr.do?" + urlencode({"newNamesrvAddr": f"{names}:9876"}), says='"data":true')
    admin.post("/ops/updateNameSvrAddr.do?" + urlencode({"nameSvrAddrList": f"{names}:9876"}), says='"data":true')
    admin.get("/cluster/list.query", says="brokerAddrTable")
    admin.get("/topic/route.query?topic=goods", says=broker)

    product.does("lets somebody look who may change nothing")
    reader = login(product, "user1", "user")
    reader.get("/topic/list.query?skipSysProcess=true&skipRetryAndDlq=false", says="goods")
    reader.get("/message/queryMessageByTopicAndKey.query?" + urlencode({"topic": "goods", "key": "O'Brien;1"}), says=sent)

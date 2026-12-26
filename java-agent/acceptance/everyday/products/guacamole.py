"""Apache Guacamole: the desks of a shop in a browser."""
import re
import urllib.parse

SHOP = "O'Brien & Sons"
OPEN = "/guacamole/api/session/data/postgresql"

# A desk that says what somebody types there. A terminal ends a line with a carriage return.
DESK = """printf 'It is a desk. Who are you?\\r\\n> '
end=$(printf '\\r')
while read -r -d "$end" line; do
  echo "typed: $line" > /proc/1/fd/1
  printf 'so it is %s\\r\\n> ' "$line"
done
"""


def lets_in(product, **who):
    """Somebody who signs in, with what the page keeps of that."""
    user = product.user()
    user.headers["Guacamole-Token"] = user.post("/guacamole/api/tokens", form=who).json()["authToken"]
    return user


def says(*words):
    """A line of the protocol between the page and the server: each word with its length."""
    return ",".join(f"{len(str(word))}.{word}" for word in words) + ";"


def opens(user, number, kind="c", source="postgresql"):
    """Opens a desk as the page does."""
    asked = {"token": user.headers["Guacamole-Token"], "GUAC_DATA_SOURCE": source, "GUAC_ID": number, "GUAC_TYPE": kind, "GUAC_WIDTH": 1024, "GUAC_HEIGHT": 768, "GUAC_DPI": 96, "GUAC_TIMEZONE": "Asia/Tokyo",
             "GUAC_AUDIO": ["audio/L8", "audio/L16"], "GUAC_IMAGE": ["image/jpeg", "image/png", "image/webp"]}
    line = user.line("/guacamole/websocket-tunnel?" + urllib.parse.urlencode(asked, doseq=True), protocol="guacamole")
    line.says(says("sync", re.search(r"4\.sync,\d+\.(\d+)", line.hears("4.sync"))[1]))
    return line


def types(line, text):
    for letter in text + "\r":
        key = 0xFF0D if letter == "\r" else ord(letter)
        line.says(says("key", key, 1) + says("key", key, 0))


def use(product):
    product.machine("database", "postgres:18-alpine", env={"POSTGRES_DB": "guacamole", "POSTGRES_USER": "shop", "POSTGRES_PASSWORD": "sh0p"})
    product.machine("guacd", "guacamole/guacd:1.6.0", options=("--volume", "/record", "--user", "0"))
    desk = product.machine("desk", "nginx:1.31.11-alpine-slim", "sh", "-c", 'printf %s "$1" > /desk.sh && exec nc -lk -p 23 -e sh /desk.sh', "sh", DESK)
    product.machine("directory", "rroemhild/test-openldap:2.1")
    directory = {"LDAP_HOSTNAME": "directory.guacamole.example", "LDAP_PORT": "10389", "LDAP_USER_BASE_DN": "ou=people,dc=planetexpress,dc=com", "LDAP_USERNAME_ATTRIBUTE": "uid", "LDAP_GROUP_BASE_DN": "ou=people,dc=planetexpress,dc=com",
                 "LDAP_USER_SEARCH_FILTER": "(objectClass=inetOrgPerson)", "LDAP_SEARCH_BIND_DN": "cn=admin,dc=planetexpress,dc=com", "LDAP_SEARCH_BIND_PASSWORD": "GoodNewsEveryone", "LDAP_USER_ATTRIBUTES": "cn,mail"}
    product.start("guacamole/guacamole:1.6.0", 8080, ready="/guacamole/", options=("--volumes-from", "ohmyrasp-everyday-guacamole-guacd"), env={
        "GUACD_HOSTNAME": "guacd.guacamole.example", "POSTGRESQL_HOSTNAME": "database.guacamole.example", "POSTGRESQL_DATABASE": "guacamole", "POSTGRESQL_USERNAME": "shop", "POSTGRESQL_PASSWORD": "sh0p",
        "QUICKCONNECT_ENABLED": "true", "RECORDING_ENABLED": "true", "RECORDING_SEARCH_PATH": "/record"} | directory)
    product.within("guacd", "sh", "-c", f"chgrp {product.within('', 'id', '-g').strip()} /record && chmod 2770 /record")
    tables = product.within("", "/opt/guacamole/bin/initdb.sh", "--postgresql")
    product.within("database", "psql", "-h", "127.0.0.1", "-U", "shop", "-d", "guacamole", "-v", "ON_ERROR_STOP=1", stdin=tables.encode())

    product.does("lets people in")
    product.user().post("/guacamole/api/tokens", form={"username": "guacadmin", "password": "it's wrong"}, expect=403)
    ann = lets_in(product, username="guacadmin", password="guacadmin")
    ann.get(f"{OPEN}/self", says="guacadmin")
    ann.get(f"{OPEN}/schema/userAttributes")
    about = {"guac-full-name": "Cleo O'Brien", "guac-organization": SHOP, "guac-organizational-role": "sells <b>tea</b>; 50% off, a < b", "guac-email-address": "cleo@company.example", "timezone": "Asia/Tokyo", "access-window-start": "00:00:00",
             "access-window-end": "23:59:59", "valid-from": "2026-01-01", "valid-until": "2099-12-31", "disabled": "", "expired": ""}
    for name in ("cleo", "o'brien"):
        ann.post(f"{OPEN}/users", data={"username": name, "password": "cl30's; p&ss", "attributes": about})
    ann.post(f"{OPEN}/userGroups", data={"identifier": SHOP, "attributes": {"disabled": ""}})
    ann.ask("PATCH", f"{OPEN}/userGroups/{urllib.parse.quote(SHOP, safe='')}/memberUsers", data=[{"op": "add", "path": "/", "value": "cleo"}, {"op": "add", "path": "/", "value": "o'brien"}])
    ann.ask("PATCH", f"{OPEN}/users/cleo/permissions", data=[{"op": "add", "path": "/userPermissions/cleo", "value": "UPDATE"}])
    cleo = lets_in(product, username="cleo", password="cl30's; p&ss")
    cleo.get(f"{OPEN}/self", says="sells <b>tea</b>; 50% off, a < b")
    cleo.put(f"{OPEN}/users/cleo/password", data={"oldPassword": "cl30's; p&ss", "newPassword": "SELECT 1; it's new"})
    cleo.post(f"{OPEN}/users", data={"username": "joe", "password": "joe", "attributes": {}}, expect=403)
    cleo.ask("DELETE", "/guacamole/api/session")
    cleo.get(f"{OPEN}/self", expect=(401, 403))
    cleo = lets_in(product, username="cleo", password="SELECT 1; it's new")

    product.does("keeps the desks of the shop")
    group = ann.post(f"{OPEN}/connectionGroups", data={"parentIdentifier": "ROOT", "name": f"Desks of {SHOP}", "type": "ORGANIZATIONAL", "attributes": {"max-connections": "", "max-connections-per-user": "", "enable-session-affinity": ""}}).json()["identifier"]
    kept = {"recording-path": "${HISTORY_PATH}/${HISTORY_UUID}", "recording-name": "${GUAC_USERNAME}-${GUAC_DATE}", "create-recording-path": "true"}
    desks = {}
    for name, host, more in (("by name; it's upstairs", "desk.guacamole.example", {}), ("by number: 50% off", desk, {"guacd-hostname": "guacd.guacamole.example", "guacd-port": "4822"})):
        asked = {"hostname": host, "port": "23", "username": "${GUAC_USERNAME}", "username-regex": "[Nn]obody: *$", "color-scheme": "gray-black", "font-size": "12", **kept}
        desks[name] = ann.post(f"{OPEN}/connections", data={"parentIdentifier": group, "name": name, "protocol": "telnet", "parameters": asked,
                                                            "attributes": {"max-connections": "3", "max-connections-per-user": "", "weight": "", "failover-only": "", "guacd-encryption": "", **more}}).json()["identifier"]
    first, second = desks.values()
    ann.get(f"{OPEN}/connections/{first}/parameters", says="desk.guacamole.example")
    changed = ann.get(f"{OPEN}/connections/{first}").json() | {"name": "at the door; C:\\Program Files\\x or ../shop", "parameters": ann.get(f"{OPEN}/connections/{first}/parameters").json()}
    ann.put(f"{OPEN}/connections/{first}", data=changed)
    ann.ask("PATCH", f"{OPEN}/connections", data=[{"op": "add", "path": "/", "value": {"parentIdentifier": group, "name": f"{number} <b>brought</b> from a list", "protocol": "telnet", "parameters": {"hostname": f"10.213.0.{number}", "port": "23"}, "attributes": {}}} for number in (201, 202)])
    ann.get(f"{OPEN}/connectionGroups/ROOT/tree", says="202 <b>brought</b> from a list")
    ann.ask("PATCH", f"{OPEN}/users/cleo/permissions", data=[{"op": "add", "path": f"/connectionPermissions/{number}", "value": "READ"} for number in desks.values()] + [{"op": "add", "path": f"/connectionGroupPermissions/{group}", "value": "READ"}])
    seen = cleo.get(f"{OPEN}/connectionGroups/ROOT/tree?permission=READ").text
    assert "at the door" in seen and "brought" not in seen, seen
    watch = ann.post(f"{OPEN}/sharingProfiles", data={"primaryConnectionIdentifier": first, "name": "Only to look; it's safe", "parameters": {"read-only": "true"}, "attributes": {}}).json()["identifier"]

    product.does("opens them in the browser")
    line = opens(ann, first)
    types(line, "it's Ann; echo $(date) & more < here > ../there")
    product.hears("desk", "typed: it's Ann; echo $(date) & more < here > ../there")
    running = ann.get(f"{OPEN}/activeConnections").json()
    key = ann.get(f"{OPEN}/activeConnections/{next(iter(running))}/sharingCredentials/{watch}").json()["values"]["key"]
    guest = lets_in(product, key=key)
    whole = guest.get("/guacamole/api/session/data/postgresql-shared/connectionGroups/ROOT/tree").json()
    looks = opens(guest, whole["childConnections"][0]["identifier"], source="postgresql-shared")
    looks.close()
    line.close()
    line = opens(cleo, second)
    types(line, "SELECT * FROM teas WHERE name = 'Earl Grey' -- 50%")
    product.hears("desk", "typed: SELECT * FROM teas WHERE name = 'Earl Grey' -- 50%")
    line.close()

    product.does("shows who was there")
    product.pause(2)
    past = ann.get(f"{OPEN}/history/connections?" + urllib.parse.urlencode({"contains": "cleo", "order": "-startDate"})).json()
    assert past and all(each["username"] == "cleo" for each in past), past
    # With "contains" this version asks PostgreSQL something that it does not understand.
    ann.get(f"{OPEN}/history/users?order=-startDate", says="cleo")
    ann.get(f"{OPEN}/history/connections?" + urllib.parse.urlencode({"contains": "it's nobody; a < b", "order": "-startDate"}))
    seen = next(each for each in ann.get(f"{OPEN}/connections/{first}/history").json() if each["logs"])
    film = ann.get(f"{OPEN}/history/connections/{seen['identifier']}/logs/{next(iter(seen['logs']))}")
    assert film.body.startswith(b"4.size") and b"4.sync" in film.body, film.body[:300]

    product.does("asks the company's directory")
    fry = lets_in(product, username="fry", password="fry")
    fry.get("/guacamole/api/session/data/ldap/self", says="fry")
    fry.get("/guacamole/api/session/data/ldap/users", says="leela")
    product.user().post("/guacamole/api/tokens", form={"username": "fry*)(uid=*", "password": "fry"}, expect=403)

    product.does("goes where somebody asks")
    for where in ("telnet://desk.guacamole.example:23/?font-size=14", f"telnet://{desk}/?color-scheme=green-black"):
        made = ann.post("/guacamole/api/session/ext/quickconnect/create", form={"uri": where}).json()["identifier"]
        line = opens(ann, made, source="quickconnect")
        types(line, f"by {where.split('?')[1]}")
        product.hears("desk", f"typed: by {where.split('?')[1]}")
        line.close()

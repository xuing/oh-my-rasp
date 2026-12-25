"""Keycloak: who works in the company, from which directory they come, and which programs let them in."""
import base64
import hashlib
import html
import json
import re
import urllib.parse

HOME = "https://id.company.example"
# In front of it there is always somebody who speaks HTTPS and knows the public name.
PROXY = {"X_Forwarded_Proto": "https", "X_Forwarded_Host": HOME[8:], "Origin": HOME, "Referer": HOME + "/"}
TEXT = "O'Brien & Sons: a < b, 50% off; <b>today</b> only, ${name} or {0}"


def login(product, realm, name, *passwords, client="security-admin-console", back=HOME + "/admin/master/console/"):
    """Goes through the login page of a realm, with one password after the other, and takes the token that its pages work with."""
    user = product.user(**PROXY)
    secret = "Zq" * 32
    seen = base64.urlsafe_b64encode(hashlib.sha256(secret.encode()).digest()).decode().rstrip("=")
    page = user.get(f"/realms/{realm}/protocol/openid-connect/auth?" + urllib.parse.urlencode({"client_id": client, "redirect_uri": back, "state": "b1f0", "nonce": "c2e4", "response_type": "code", "response_mode": "query", "scope": "openid",
                    "code_challenge": seen, "code_challenge_method": "S256"}), says="password")
    for password in passwords:
        page = user.post("/" + html.unescape(re.search(r'action="([^"]+)"', page.text)[1]).split("/", 3)[3], form={"username": name, "password": password, "credentialId": ""}, expect=302 if password == passwords[-1] else 200)
    code = urllib.parse.parse_qs(urllib.parse.urlsplit(page.headers["Location"]).query)["code"][0]
    tokens = user.post(f"/realms/{realm}/protocol/openid-connect/token", form={"grant_type": "authorization_code", "code": code, "client_id": client, "redirect_uri": back, "code_verifier": secret}).json()
    user.headers["Authorization"] = "Bearer " + tokens["access_token"]
    return user, tokens


def use(product):
    ldap = product.machine("ldap", "rroemhild/test-openldap:2.1")
    mail = product.mail("mail")
    other = {"issuer": "https://id.partner.example", "authorization_endpoint": "https://id.partner.example/auth", "token_endpoint": "http://site.keycloak.example/token", "jwks_uri": "http://site.keycloak.example/keys", "userinfo_endpoint": "http://site.keycloak.example/me"}
    site = product.site("site", {"/.well-known/openid-configuration": json.dumps(other), "/logout": "{}"})
    product.start("quay.io/keycloak/keycloak:26.8.4", 8080, "start", "--http-enabled=true", "--hostname-strict=false", "--proxy-headers=xforwarded", java="JAVA_OPTS_APPEND", ready="/realms/master",
                  env={"KC_BOOTSTRAP_ADMIN_USERNAME": "admin", "KC_BOOTSTRAP_ADMIN_PASSWORD": "company-1"})

    product.does("lets its administrator in, who mistypes the password first")
    admin, _ = login(product, "master", "admin", "company-2", "company-1")
    admin.put("/admin/realms/master", data={"accessTokenLifespan": 3600})
    admin, _ = login(product, "master", "admin", "company-1")
    admin.get("/admin/serverinfo", says="26.8.4")
    me = admin.get("/admin/realms/master/users?username=admin").json()[0]
    admin.put(f"/admin/realms/master/users/{me['id']}", data={**me, "email": "admin@company.example"})

    product.does("gets a realm for the company, with its own words and its mail server")
    admin.post("/admin/realms", data={"realm": "company", "enabled": True, "displayName": "O'Brien & Sons", "displayNameHtml": "<div class=\"kc-logo-text\"><span>O'Brien &amp; Sons</span></div>", "registrationAllowed": True, "resetPasswordAllowed": True,
               "internationalizationEnabled": True, "supportedLocales": ["en", "ja"], "defaultLocale": "en", "eventsEnabled": True, "adminEventsEnabled": True, "adminEventsDetailsEnabled": True, "passwordPolicy": "length(8) and notUsername(undefined)"})
    admin.put("/admin/realms/company/localization/en/loginAccountTitle", data=TEXT.encode(), headers={"Content-Type": "text/plain"})
    for host in (mail, "mail.keycloak.example"):
        server = {"host": host, "port": "25", "from": "login@company.example", "fromDisplayName": "O'Brien & Sons", "auth": "false", "ssl": "false", "starttls": "false"}
        admin.post("/admin/realms/company/testSMTPConnection", data=server)
    product.hears("mail", "Subject:")
    admin.put("/admin/realms/company", data={"smtpServer": server})

    product.does("gets the programs of the company")
    shop = {"clientId": "shop", "name": "O'Brien & Sons: a < b", "publicClient": True, "redirectUris": ["https://shop.company.example/*"], "webOrigins": ["+"], "rootUrl": "https://shop.company.example",
            "attributes": {"backchannel.logout.url": f"http://{site}/logout", "backchannel.logout.session.required": "true", "post.logout.redirect.uris": "+"}}
    admin.post("/admin/realms/company/clients", data=shop)
    admin.post("/admin/realms/company/clients", data={"clientId": "batch", "secret": "company-3", "serviceAccountsEnabled": True, "standardFlowEnabled": False})
    number = admin.get("/admin/realms/company/clients?clientId=shop&search=true").json()[0]["id"]
    admin.post(f"/admin/realms/company/clients/{number}/protocol-mappers/models", data={"name": "company", "protocol": "openid-connect", "protocolMapper": "oidc-hardcoded-claim-mapper", "config": {"claim.name": "company", "claim.value": "O'Brien & Sons", "jsonType.label": "String", "id.token.claim": "true", "access.token.claim": "true"}})

    product.does("gets people, groups and roles")
    for name, last in (("ann", "O'Brien"), ("bob", "Select")):
        admin.post("/admin/realms/company/users", data={"username": name, "email": f"{name}@company.example", "emailVerified": True, "firstName": name.title(), "lastName": last, "enabled": True, "credentials": [{"type": "password", "value": "company-4", "temporary": False}]})
    admin.post("/admin/realms/company/groups", data={"name": "R&D (all)", "attributes": {"place": ["C:\\Program Files\\x"]}})
    admin.post("/admin/realms/company/roles", data={"name": "buyer", "description": "May buy; 50% off, ../ and ${name}"})
    ann = admin.get("/admin/realms/company/users?search=O%27Brien&briefRepresentation=true&first=0&max=11", says='"ann"').json()[0]["id"]
    admin.get("/admin/realms/company/users?q=" + urllib.parse.quote("place:'x' or 1=1"))
    admin.post(f"/admin/realms/company/users/{ann}/role-mappings/realm", data=[admin.get("/admin/realms/company/roles/buyer").json()])

    product.does("asks the directory of the company who may log in")
    for name, host in (("by-number", ldap), ("by-name", "ldap.keycloak.example")):
        there = {"connectionUrl": f"ldap://{host}:10389", "bindDn": "cn=admin,dc=planetexpress,dc=com", "bindCredential": "GoodNewsEveryone", "authType": "simple", "useTruststoreSpi": "always", "startTls": "false", "connectionTimeout": ""}
        admin.post("/admin/realms/company/testLDAPConnection", data={**there, "action": "testConnection"})
        admin.post("/admin/realms/company/testLDAPConnection", data={**there, "action": "testAuthentication"})
        # Finding 10: the filter of the setting is a whole one, and Keycloak puts it into another one.
        settings = {**there, "vendor": "other", "enabled": "true", "editMode": "READ_ONLY", "usersDn": "ou=people,dc=planetexpress,dc=com", "usernameLDAPAttribute": "uid", "rdnLDAPAttribute": "uid", "uuidLDAPAttribute": "entryUUID", "userObjectClasses": "inetOrgPerson",
                    "customUserSearchFilter": "(|(uid=fry)(uid=leela))", "searchScope": "2", "pagination": "false", "importEnabled": "true", "batchSizeForSync": "1000", "priority": "0"}
        where = admin.post("/admin/realms/company/components", data={"name": name, "providerId": "ldap", "providerType": "org.keycloak.storage.UserStorageProvider", "config": {key: [value] for key, value in settings.items()}}).headers["Location"].rsplit("/", 1)[1]
        admin.post(f"/admin/realms/company/user-storage/{where}/sync?action=triggerFullSync", says="imported users")
        login(product, "company", "fry", "fry", client="shop", back="https://shop.company.example/")
        admin.ask("DELETE", f"/admin/realms/company/components/{where}")

    product.does("trusts the login of a partner")
    for name, host in (("number", site), ("name", "site.keycloak.example")):
        found = admin.post("/admin/realms/company/identity-provider/import-config", data={"providerId": "oidc", "fromUrl": f"http://{host}/.well-known/openid-configuration"}, says="id.partner.example").json()
        admin.post("/admin/realms/company/identity-provider/instances", data={"alias": name, "displayName": "O'Brien & Sons", "providerId": "oidc", "enabled": True, "config": {**found, "clientId": "company", "clientSecret": "company-5", "clientAuthMethod": "client_secret_post"}})
    product.user(**PROXY).get("/realms/company/protocol/openid-connect/auth?client_id=shop&response_type=code&scope=openid&redirect_uri=https%3A%2F%2Fshop.company.example%2F", says="O&#39;Brien &amp; Sons")

    product.does("lets somebody else in, who mistypes the password first, changes what it knows of him, and goes")
    user, tokens = login(product, "company", "ann", "company-5", "company-4", client="account-console", back=HOME + "/realms/company/account/")
    user.headers["Accept"] = "application/json"
    known = user.get("/realms/company/account/?userProfileMetadata=true", says="O'Brien").json()
    user.post("/realms/company/account/", data={**known, "lastName": "O'Brien Smith"})
    user.get("/realms/company/account/sessions/devices", says="203.0.113.1")
    user.ask("GET", "/realms/company/protocol/openid-connect/logout?" + urllib.parse.urlencode({"id_token_hint": tokens["id_token"], "post_logout_redirect_uri": HOME + "/realms/company/account/"}), expect=302)
    user, tokens = login(product, "company", "ann", "company-4", client="shop", back="https://shop.company.example/")
    user.get("/realms/company/protocol/openid-connect/userinfo", says="O'Brien Smith")
    user.post("/realms/company/protocol/openid-connect/logout", form={"client_id": "shop", "refresh_token": tokens["refresh_token"]})
    product.hears("site", "POST /logout")

    product.does("lets programs in")
    program = product.program(**{name: PROXY[name] for name in PROXY if name.startswith("X_")})
    program.post("/realms/company/protocol/openid-connect/token", form={"grant_type": "client_credentials", "client_id": "batch", "client_secret": "company-3"}, says="access_token")
    said = program.post("/realms/master/protocol/openid-connect/token", form={"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": "company-1"}, says="access_token")
    program.headers["Authorization"] = "Bearer " + said.json()["access_token"]
    program.get("/admin/realms/company/users?search=ann", says="O'Brien Smith")

    product.does("shows what happened, and gives the realm out and takes it in again")
    admin.get("/admin/realms/company/events?type=LOGIN_ERROR&first=0&max=101", says="invalid_user_credentials")
    admin.get("/admin/realms/company/admin-events?first=0&max=101", says="planetexpress")
    realm = admin.post("/admin/realms/company/partial-export?exportClients=true&exportGroupsAndRoles=true", says="shop.company.example").json()
    admin.post("/admin/realms/company/partialImport", data={"ifResourceExists": "OVERWRITE", "clients": [each for each in realm["clients"] if each["clientId"] == "shop"], "roles": {"realm": [{"name": "buyer", "description": "It's a < b"}]}}, says='"overwritten"')
    admin.ask("DELETE", "/admin/realms/company")
    admin.post("/admin/realms", data=realm)  # What the page sends for a file that somebody chose.
    admin.get("/admin/realms/company/clients?clientId=shop&search=true", says="shop.company.example")

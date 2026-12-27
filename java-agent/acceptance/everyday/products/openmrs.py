"""OpenMRS: the records of a hospital. It takes about eight minutes until it has made its tables."""
import datetime
import re
import time
import urllib.parse

REST = "/openmrs/ws/rest/v1"
PAGE = {"Accept": "text/html,application/xhtml+xml"}
LETTER = b"%PDF-1.4\n1 0 obj <</Type /Catalog /Pages 2 0 R>> endobj\n2 0 obj <</Type /Pages /Kids [] /Count 0>> endobj\n% it's open; a < b, see ../notes\ntrailer <</Root 1 0 R>>\n%%EOF\n"
CODE = {"Greeting.java": """package org.openmrs.module.greeting;
public class Greeting extends org.openmrs.module.BaseModuleActivator {}
"""}
MODULE = {"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", "config.xml": """<?xml version="1.0" encoding="UTF-8"?>
<module configVersion="1.2">
  <id>greeting</id><name>Greeting</name><version>1.0.0</version><package>org.openmrs.module.greeting</package><author>Ann Lee</author><description>Says hello, and what's new</description>
  <activator>org.openmrs.module.greeting.Greeting</activator><require_version>2.0.0</require_version>
  <globalProperty><property>greeting.words</property><defaultValue>It's open; a &lt; b</defaultValue><description>What it says</description></globalProperty>
  <messages><lang>en</lang><file>messages.properties</file></messages>
</module>
""", "messages.properties": "greeting.title=Greeting of the hospital\n", "webModuleApplicationContext.xml": """<?xml version="1.0" encoding="UTF-8"?>
<beans xmlns="http://www.springframework.org/schema/beans" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://www.springframework.org/schema/beans http://www.springframework.org/schema/beans/spring-beans.xsd">
  <bean id="greetingPage" class="org.springframework.web.servlet.mvc.ParameterizableViewController"><property name="viewName" value="/module/greeting/greeting"/></bean>
  <bean class="org.springframework.web.servlet.handler.SimpleUrlHandlerMapping"><property name="order" value="98"/><property name="mappings"><props><prop key="/module/greeting/greeting.form">greetingPage</prop></props></property></bean>
</beans>
""", "web/module/greeting.jsp": """<%@ page contentType="text/html;charset=UTF-8" %><p>It's open on <%= java.time.LocalDate.now() %>: ${1 + 1} cups</p>
""", "web/module/resources/cup.svg": '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><circle cx="8" cy="8" r="6"/></svg>\n'}


def token(user):
    """A script of each page puts this into its forms."""
    # Right after the start the script comes without one.
    for _ in range(60):
        if found := re.search(r"masterTokenValue = '([^']+)'", user.get("/openmrs/csrfguard").text):
            return found.group(1)
        time.sleep(1)
    raise AssertionError("/openmrs/csrfguard names no token")


def login(product, name, password, is_let_in=True):
    user = product.user()
    user.get("/openmrs/login.htm")
    user.post("/openmrs/ms/legacyui/loginServlet", form={"uname": name, "pw": password, "redirect": "", "refererURL": f"{product.base}/openmrs/", "OWASP-CSRFTOKEN": token(user)}, expect=302)
    user.get(f"{REST}/session", says=f'"authenticated":{str(is_let_in).lower()}')
    return user


def use(product):
    database = product.machine("database", "mariadb:10.11.7", "--character-set-server=utf8mb4", "--collation-server=utf8mb4_general_ci", env={"MYSQL_ROOT_PASSWORD": "company-1", "MYSQL_DATABASE": "openmrs", "MYSQL_USER": "openmrs", "MYSQL_PASSWORD": "company-2"})
    # Without the dictionaries and the invented patients of its demonstration, which take ten minutes more.
    settings = "/openmrs/distribution/openmrs_config"
    product.start("openmrs/openmrs-reference-application-3-backend:3.8.0", 8080, ready="/openmrs/health/started", seconds=1200, options=(f"--tmpfs={settings}/ocl", f"--tmpfs={settings}/globalproperties/referenceapplication-showcase"),
                  env={"OMRS_DB_HOSTNAME": database, "OMRS_DB_USERNAME": "openmrs", "OMRS_DB_PASSWORD": "company-2"})

    product.does("lets its administrator in, who mistypes the password first")
    login(product, "admin", "Admin12", is_let_in=False)
    admin = login(product, "admin", "Admin123")

    def one(path, name):
        return next(each["uuid"] for each in admin.get(f"{REST}/{path}?v=custom:(uuid,display)&limit=100").json()["results"] if each["display"] == name)

    product.does("is told who works there, and how things are called")
    ward = admin.post(f"{REST}/role", data={"name": "Ward: O'Brien & Sons", "description": "Nurses who take people in; at night", "privileges": ["Get Admission Locations", "Get Beds", "Get Bed Tags", "Create Attachments", "View Attachments"],
                                            "inheritedRoles": [one("role", "Organizational: Nurse"), one("role", "Application: Registers Patients")]}).json()["uuid"]
    admin.post(f"{REST}/user", data={"username": "ann", "password": "Green-cups-2026", "person": {"names": [{"givenName": "Ann", "familyName": "O'Brien"}], "gender": "F"}, "roles": [ward]})
    admin.post(f"{REST}/systemsetting", data={"property": "company.greeting", "value": "O'Brien & Sons: a < b; ${name} -- 50% off", "description": "SELECT the best tea"})
    admin.post(f"{REST}/location", data={"name": "Tea room; west", "description": "It's behind ../ and C:\\Program Files", "tags": []})
    admin.get("/openmrs/admin/maintenance/globalProps.form", headers=PAGE, says="50% off")

    product.does("lets a nurse take a patient in")
    nurse = login(product, "ann", "Green-cups-2026")
    source = next(each["uuid"] for each in nurse.get(f"{REST}/idgen/identifiersource?v=default").json()["results"] if each["name"] == "Generator for OpenMRS ID")
    number = nurse.post(f"{REST}/idgen/identifiersource/{source}/identifier", data={}).json()["identifier"]
    ward = one("location", "Inpatient Ward")
    patient = nurse.post(f"{REST}/patient/", data={
        "person": {"names": [{"preferred": True, "givenName": "Séan", "middleName": "a < b", "familyName": "O'Brien"}], "gender": "M", "birthdate": "1970-01-01", "addresses": [{"address1": "Tea & Cup Lane; 1", "cityVillage": "Kanazawa", "country": "Japan"}]},
        "identifiers": [{"identifier": number, "identifierType": one("patientidentifiertype", "OpenMRS ID"), "location": ward, "preferred": True}]}).json()["uuid"]
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+0000")
    nurse.post(f"{REST}/visit", data={"patient": patient, "location": ward, "startDatetime": now, "visitType": one("visittype", "Facility Visit")})
    nurse.post(f"{REST}/attachment", files={"patient": patient, "fileCaption": "Letter of O'Brien; 50% off", "file": ("Letter of O'Brien & Sons.pdf", "application/pdf", LETTER)})
    for words in ("O'Brien", "sean o'b", number, "a < b", "100%", "tea -- or 1 = 1"):
        nurse.get(f"{REST}/patient?" + urllib.parse.urlencode({"q": words, "v": "custom:(uuid,display)"}), says='"results"')
    nurse.get(f"{REST}/patient?" + urllib.parse.urlencode({"q": "O'Brien"}), says="Séan")
    nurse.get("/openmrs/ws/fhir2/R4/Patient?" + urllib.parse.urlencode({"name": "O'Brien", "_count": 5}), says="Kanazawa")

    product.does("gets a module that its administrator has as a file")
    made = product.compiled(CODE, "/usr/local/tomcat/webapps/openmrs/WEB-INF/lib/*.jar")
    module = product.packed({**MODULE, "lib/greeting-api-1.0.0.jar": product.packed({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", **made})})
    # OpenMRS writes the module's page into its own WEB-INF/view.
    admin.post("/openmrs/admin/modules/module.list", files={"moduleFile": ("greeting-1.0.0.omod", "application/octet-stream", module), "action": "upload", "OWASP-CSRFTOKEN": token(admin)}, expect=302)
    admin.get("/openmrs/admin/modules/module.list", headers=PAGE, says="Says hello")
    admin.get("/openmrs/module/greeting/greeting.form", headers=PAGE, says="2 cups")
    admin.get("/openmrs/moduleResources/greeting/cup.svg", says="circle")

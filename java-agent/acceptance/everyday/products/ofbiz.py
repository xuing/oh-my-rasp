"""OFBiz: a company keeps its people, goods and texts in it, and its administrator looks after the data."""
import re
import struct
import zlib
from urllib.parse import urlencode

GROOVY = """// The three newest goods, as the page itself shows how to ask for them.
import org.apache.ofbiz.entity.util.EntityFindOptions
EntityFindOptions findOptions = new EntityFindOptions()
findOptions.setMaxRows(3)
List products = delegator.findList('Product', null, null, null, findOptions, false)
if (products != null) {
    recordValues.addAll(products)
}
condition = EntityCondition.makeCondition('productId', EntityOperator.NOT_EQUAL, null)
product = EntityQuery.use(delegator).from('Product').where(condition).orderBy('-createdStamp').queryFirst()
if (product && "it's ${product.productName}".length() > 3) recordValues << product
"""
DATA = """<entity-engine-xml>
  <Party partyId="OBRIEN" partyTypeId="PARTY_GROUP" description="O'Brien &amp; Sons; 50% off -- a &lt; b"/>
  <PartyGroup partyId="OBRIEN" groupName="O'Brien &amp; Sons"/>
  <SystemProperty systemResourceId="general" systemPropertyId="mail.notifications.enabled" systemPropertyValue="Y"/>
</entity-engine-xml>"""
# It takes neither signs of HTML nor a backslash in its texts.
TEXT = "It's good tea; 50% off -- ${1+1} #{x} C:/Program Files/x ../ count(*) is slow"


def square(size):
    """A green square, as a PNG. The shop makes other sizes of it, so one pixel is too little."""
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    lines = (b"\0" + b"\x20\x80\x40" * size) * size
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(lines)) + chunk(b"IEND", b"")


def use(product):
    mail = product.mail("mail")
    product.start("ghcr.io/apache/ofbiz:24.09.09-preloaddemo", 8443, scheme="https", ready="/webtools/control/main", seconds=200, env={"OFBIZ_HOST": "shop.company.example"})

    def enters(password, status):
        user = product.user(Host="shop.company.example")
        user.get("/webtools/control/main")
        user.post("/webtools/control/login", form={"USERNAME": "admin", "PASSWORD": password, "JavaScriptEnabled": "Y"}, expect=status)
        return user

    product.does("lets its administrator in, who mistypes the password first")
    enters("ofbix", (200, 401))
    admin = enters("ofbiz", (200, 302))

    def lets_in(program):
        """Each program of the suite has a door of its own, and one login opens all of them."""
        admin.get(f"/{program}/control/main", expect=(200, 302, 401))
        admin.post(f"/{program}/control/login", form={"USERNAME": "admin", "PASSWORD": "ofbiz", "JavaScriptEnabled": "Y"}, expect=(200, 302))

    product.does("keeps people")
    lets_in("partymgr")
    made = admin.post("/partymgr/control/createPerson", form={"firstName": "Philip J.", "lastName": "O'Brien", "comments": TEXT}, expect=302).headers["Location"]
    person = re.search(r"partyId=(\w+)", made).group(1)
    admin.post("/partymgr/control/createPartyNote", form={"partyId": person, "noteName": "It's 1", "note": TEXT})
    admin.get(f"/partymgr/control/viewprofile?partyId={person}", says="good tea")
    for name, found in (("O'Brien", "Philip J."), ("%Brien%", "Philip J."), ("a; 50% off -- today", ""), ("x' OR 'a' = 'a", ""), ("${1+1}", ""), ("count(*) is slow, or 1 = 1", "")):
        admin.post("/partymgr/control/findparty", form={"lookupFlag": "Y", "lastName": name, "partyId": "", "sortField": "-lastName"}, says=found)

    product.does("keeps goods with texts and pictures")
    lets_in("catalog")
    admin.post("/catalog/control/createProduct", form={"productId": "TEA-1", "productTypeId": "FINISHED_GOOD", "internalName": "O'Brien's tea", "productName": "O'Brien's tea", "description": "Tea & more", "longDescription": TEXT}, expect=(200, 302))
    admin.post("/catalog/control/createSimpleTextContentForProduct", form={"productId": "TEA-1", "productContentTypeId": "LONG_DESCRIPTION", "text": TEXT, "description": "Tea", "localeString": "en"})
    admin.get("/catalog/control/EditProductContent?productId=TEA-1", says="Description - Long")
    admin.post("/catalog/control/UploadProductImage?productId=TEA-1&up_load_file_type=small", files={"fname": ("O'Brien's tea.png", "image/png", square(64))})
    product.user(Host="shop.company.example").get("/images/products/TEA-1/small.png", says="IHDR")
    admin.get("/catalog/control/keywordsearch?" + urlencode({"SEARCH_STRING": "O'Brien tea & cups", "SEARCH_OPERATOR": "OR", "sortOrder": "SortKeywordRelevancy"}), says="TEA-1")

    product.does("prints an order")
    lets_in("ordermgr")
    admin.get("/ordermgr/control/orderview?orderId=DEMO10090", says="DEMO10090")
    assert admin.get("/ordermgr/control/order.pdf?orderId=DEMO10090").body[:5] == b"%PDF-"

    product.does("answers its administrator, who asks in SQL")
    for query in ("SELECT PRODUCT_ID, PRODUCT_NAME FROM PRODUCT WHERE PRODUCT_NAME LIKE '%Brien''s%' ORDER BY 1", "select count(*) from PARTY where PARTY_TYPE_ID = 'PERSON'"):
        admin.post("/webtools/control/EntitySQLProcessor", form={"sqlCommand": query, "group": "org.apache.ofbiz", "rowLimit": "200", "submitButton": "Submit"}, says="Returned")

    product.does("reads and writes its data as XML")
    admin.post("/webtools/control/entityImport", form={"fulltext": DATA, "filename": "", "fmfilename": "", "txTimeout": "7200"}, says="Got 3 entities")
    admin.get("/webtools/control/FindGeneric?" + urlencode({"entityName": "PartyGroup", "find": "true", "groupName": "O'Brien & Sons", "noConditionFind": "Y"}))
    admin.get("/webtools/control/ViewGeneric?entityName=Party&partyId=OBRIEN", says="Sons")
    folder = "/ofbiz/runtime/data"
    admin.post("/webtools/control/xmldsdump", form={"outpath": folder, "filename": "people.xml", "entityName": "PartyGroup"}, says="people.xml")
    admin.post("/webtools/control/entityImport", form={"fulltext": "", "filename": f"{folder}/people.xml", "fmfilename": "", "txTimeout": "7200"}, says="Got ")

    product.does("does work at once and later")
    lets = {"SERVICE_NAME": "testScv", "POOL_NAME": "pool", "message": TEXT}
    admin.post("/webtools/control/scheduleServiceSync", form={**lets, "_RUN_SYNC_": "Y"}, expect=(200, 302))
    admin.post("/webtools/control/scheduleService", form={**lets, "SERVICE_TIME": "", "JOB_NAME": "it's 1"}, expect=(200, 302))
    letter = {"SERVICE_NAME": "sendMail", "POOL_NAME": "pool", "sendVia": mail, "sendTo": "ann@company.example", "sendFrom": "shop@company.example", "subject": "It's a < b", "body": TEXT, "contentType": "text/plain"}
    admin.post("/webtools/control/scheduleServiceSync", form={**letter, "_RUN_SYNC_": "Y"}, expect=(200, 302))
    product.hears("mail", "Subject: It's a < b")

    product.does("answers its administrator, who asks in Groovy")
    # His script says "null)" and "(product", and so do the statements that OFBiz makes itself.
    admin.post("/webtools/control/ProgramExport", form={"groovyProgram": product.typed(GROOVY)}, says="TEA-1")

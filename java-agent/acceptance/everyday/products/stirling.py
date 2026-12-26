"""Stirling-PDF: people bring a file, say what to do with it, and take the result home."""
import json
import struct
import time
import zlib

TYPES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"""
LINKS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"""
LETTER = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Orders of O'Brien &amp; Sons: a &lt; b, 50% off; today only. SELECT the best tea, ../ is a folder</w:t></w:r></w:p></w:body></w:document>"""
PAGE = """<!DOCTYPE html><html><head><title>It's open</title><style>h1 { color: green } td { border: 1px solid }</style></head>
<body><h1>Orders of O'Brien &amp; Sons</h1><p>a &lt; b, 50% off; today only. <b>SELECT</b> the best tea</p><table><tr><td>Tea pot</td><td>9</td></tr></table></body></html>"""
NOTES = """# Orders of O'Brien & Sons

It's *a < b*, 50% off; today only. `${name}` and {{x}} are no places, C:\\Program Files\\x is a folder.

| name | size |
|---|---|
| Tea pot | 9 |
"""
MAIL = """From: Ann <ann@company.example>\r\nTo: fry@company.example\r\nSubject: It's open: a < b\r\nDate: Thu, 24 Dec 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Tea for <b>O'Brien &amp; Sons</b></p>\r\n"""
PDF = "application/pdf"
WORD = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


def picture(width=60, height=40):
    """A green picture as a camera or a drawing program writes it."""
    def part(kind, content):
        return struct.pack(">I", len(content)) + kind + content + struct.pack(">I", zlib.crc32(kind + content))
    lines = b"".join(b"\0" + b"\x20\x90\x40" * width for _ in range(height))
    return b"\x89PNG\r\n\x1a\n" + part(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) + part(b"IDAT", zlib.compress(lines)) + part(b"IEND", b"")


def use(product):
    pages = product.site("pages", {"/orders": PAGE})
    product.start("stirlingtools/stirling-pdf:3.6.3", 8080, java="JAVA_CUSTOM_OPTS", ready="/api/v1/info/status", seconds=300, env={"SYSTEM_ENABLEURLTOPDF": "true"})

    def login(name, password, **more):
        user = product.user()
        said = user.post("/api/v1/auth/login", data={"username": name, "password": password}, **more)
        if said.status == 200:
            user.headers["Authorization"] = "Bearer " + said.json()["session"]["access_token"]
        return user

    def makes(user, what, file, says=b"%PDF", **settings):
        """Brings a file, or several, with some settings, and gets another one."""
        made = user.ask("POST", f"/api/v1/{what}", files={"fileInput": file, **settings})
        assert says in made.body, (what, made.headers, made.body[:300])
        return made.body

    def reads(user, content, *words):
        """Looks whether these words are in a document."""
        text = makes(user, "convert/pdf/text", ("x.pdf", PDF, content), says=b"", outputFormat="txt").decode("utf-8", "replace")
        assert all(word in " ".join(text.split()) for word in words), text[:900]

    product.does("lets its administrator in, who mistypes the password first and chooses a new one")
    login("admin", "sterling", expect=401)
    ann = login("admin", "stirling")
    ann.post("/api/v1/user/change-password-on-login?currentPassword=stirling&newPassword=Green-cups-2026&confirmPassword=Green-cups-2026")
    ann = login("admin", "Green-cups-2026")

    product.does("turns letters, pages, notes, mails and pictures into PDF")
    letter = product.packed({"[Content_Types].xml": TYPES, "_rels/.rels": LINKS, "word/document.xml": LETTER})
    first = makes(ann, "convert/file/pdf", ("Q3 report (final) & notes.docx", WORD, letter))
    reads(ann, first, "Orders of O'Brien & Sons: a < b, 50% off; today only.")
    page = makes(ann, "convert/html/pdf", ("It's open; 50% off.html", "text/html", PAGE.encode()), zoom="1")
    reads(ann, page, "Orders of O'Brien & Sons", "SELECT the best tea", "Tea pot 9")
    whole = product.packed({"index.html": PAGE.replace("</body>", '<img src="green.png"></body>'), "green.png": picture()})
    makes(ann, "convert/html/pdf", ("shop.zip", "application/zip", whole), zoom="1")
    notes = makes(ann, "convert/markdown/pdf", ("../notes of O'Brien.md", "text/markdown", NOTES.encode()))
    reads(ann, notes, "${name} and {{x}} are no places", "C:\\Program Files\\x is a folder")
    makes(ann, "convert/eml/pdf", ("Tea.eml", "message/rfc822", MAIL.encode()), includeAttachments="true", maxAttachmentSizeMB="10", downloadHtml="false", includeAllRecipients="true")
    makes(ann, "convert/img/pdf", [("green $(1).png", "image/png", picture()), ("b.png", "image/png", picture(80, 30))], fitOption="fillPage", colorType="color", autoRotate="true")
    makes(ann, "convert/svg/pdf", ("a.svg", "image/svg+xml", b'<svg xmlns="http://www.w3.org/2000/svg" width="90" height="40"><text x="5" y="20">It\'s open</text></svg>'))

    product.does("puts documents together, takes them apart and writes on them")
    both = makes(ann, "general/merge-pdfs", [("Q3 report (final) & notes.pdf", PDF, first), ("O'Brien's; 50% off.pdf", PDF, page), ("notes $(x).pdf", PDF, notes)],
                 sortType="byFileName", generateToc="true", removeCertSign="true", clientFileIds='["a", "b", "c"]')
    reads(ann, both, "a < b, 50% off; today only. ${name}", "SELECT the best tea, ../ is a folder")
    doc = ("Q3 report (final) & notes.pdf", PDF, both)
    makes(ann, "general/split-pages", doc, says=b"PK", pageNumbers="1,3")
    makes(ann, "general/rotate-pdf", doc, angle="90")
    makes(ann, "general/rearrange-pages", doc, pageNumbers="2,1", customMode="")
    marked = makes(ann, "security/add-watermark", doc, watermarkType="text", watermarkText="It's a draft; <b>50%</b> ${name} | rm -rf /", alphabet="roman", fontSize="30", rotation="45", opacity="0.5",
                   widthSpacer="50", heightSpacer="50", customColor="#d3d3d3", convertPDFToImage="false")
    reads(ann, marked, "a draft; <b>50%</b> ${name}")
    makes(ann, "misc/add-stamp", doc, pageNumbers="1", stampType="text", stampText="Seen @date by O'Brien; page @page_number of @total_pages\\n$(date)", alphabet="roman", fontSize="20", rotation="0", opacity="0.5",
          position="5", overrideX="-1", overrideY="-1", customMargin="medium", customColor="#d3d3d3")
    makes(ann, "misc/add-page-numbers", doc, customMargin="medium", position="8", startingNumber="1", pagesToNumber="all", customText="{n} / {total}: {filename}", fontSize="12", fontType="times", fontColor="#000000")
    makes(ann, "misc/update-metadata", doc, deleteAll="false", author="Ann O'Brien & Sons", title="Orders; a < b", subject="select * from orders", keywords="tea, ../pots", creator="", producer="", creationDate="",
          modificationDate="", trapped="Unknown", **{"allRequestParams[customKey1]": "Shop", "allRequestParams[customValue1]": "It's ${open}"})
    makes(ann, "misc/add-attachments", doc, attachments=[("a & b $(x).txt", "text/plain", b"It's open"), ("../c.html", "text/html", PAGE.encode())])
    locked = makes(ann, "security/add-password", doc, ownerPassword="it's; a < b $(x)", password="green cups' --help", keyLength="256", preventPrinting="true")
    makes(ann, "security/remove-password", ("locked.pdf", PDF, locked), password="green cups' --help")
    makes(ann, "security/sanitize-pdf", doc, removeJavaScript="true", removeEmbeddedFiles="true", removeXMPMetadata="false", removeMetadata="false", removeLinks="false", removeFonts="false")
    makes(ann, "security/auto-redact", doc, listOfText="O'Brien\nTea", useRegex="false", wholeWordSearch="false", redactColor="#000000", customPadding="0.1", convertPDFToImage="false")
    makes(ann, "misc/auto-rename", doc, useFirstTextAsFallback="true")

    product.does("asks other programs of the machine for help")
    makes(ann, "misc/compress-pdf", doc, optimizeLevel="6", expectedOutputSize="", linearize="true", normalize="true", grayscale="true")
    makes(ann, "misc/repair", doc)
    makes(ann, "convert/pdf/pdfa", doc, outputFormat="pdfa-2b")
    makes(ann, "convert/pdf/html", doc, says=b"PK")
    makes(ann, "convert/pdf/word", doc, says=b"PK", outputFormat="docx")
    scan = makes(ann, "convert/pdf/img", doc, says=b"PNG", imageFormat="png", singleOrMultiple="single", colorType="color", dpi="200", pageNumbers="1")
    scan = makes(ann, "convert/img/pdf", ("Scan of O'Brien; page 1 (new).png", "image/png", scan), fitOption="fitDocumentToImage", colorType="color", autoRotate="false")
    read = makes(ann, "misc/ocr-pdf", ("Scan of O'Brien; page 1 (new) $(x).pdf", PDF, scan), languages="eng", sidecar="false", deskew="true", clean="true", cleanFinal="false", ocrType="force-ocr",
                 ocrRenderType="hocr", removeImagesAfter="false")
    reads(ann, read, "50% off; today only.")

    product.does("does several things one after another")
    steps = [{"operation": "/api/v1/general/rotate-pdf", "parameters": {"angle": 180, "fileInput": "automated"}},
             {"operation": "/api/v1/security/add-watermark", "parameters": {"watermarkType": "text", "watermarkText": "O'Brien; a < b", "alphabet": "roman", "fontSize": 20, "rotation": 0, "opacity": 0.5,
                                                                            "widthSpacer": 50, "heightSpacer": 50, "fileInput": "automated"}}]
    plan = json.dumps({"name": "Prepare O'Brien's letters", "pipeline": steps, "outputDir": "{outputFolder}/{folderName}", "outputFileName": "{filename}-{pipelineName}-{date}"})
    made = ann.ask("POST", "/api/v1/pipeline/handleData", files={"fileInput": [doc, ("b.pdf", PDF, page)], "json": plan})
    assert made.body.startswith(b"PK"), made.body[:300]

    product.does("says that it fetches no page from a machine of the company, by its name and by its number")
    for host in ("pages.stirling.example", pages):
        no = ann.post("/api/v1/convert/url/pdf", files={"urlInput": f"http://{host}/orders"}, expect=303)
        assert "urlNotReachable" in no.headers["Location"], no.headers

    product.does("lets somebody else in, with a password and with a key")
    ann.post("/api/v1/user/admin/saveUser?username=fry&password=company-2&role=ROLE_USER&authType=web")
    fry = login("fry", "company-2")
    makes(fry, "convert/markdown/pdf", ("mine.md", "text/markdown", NOTES.encode()))
    fry.get("/api/v1/admin/settings", expect=403)
    program = product.program(X_API_KEY=fry.post("/api/v1/user/get-api-key").json()["apiKey"])
    makes(program, "convert/file/pdf", ("Tea (new) & more.docx", WORD, letter))
    fry.post("/api/v1/auth/logout")

    product.does("changes how it looks")
    ann.put("/api/v1/admin/settings", data={"settings": {"ui.appNameNavbar": "O'Brien & Sons: a < b, 50% off ${name}", "ui.homeDescription": "<b>It's open</b>; ../"}})
    ann.get("/api/v1/admin/settings/delta", says="50% off ${name}")

    product.does("works through a folder on its own machine, once a minute")
    folder = "/pipeline/watchedFolders/O'Brien & Sons"
    keep = 'mkdir -p "$(dirname "$1")" && cat > "$1"'
    product.within("", "su", "ubuntu", "-s", "/bin/sh", "-c", keep, "-", f"{folder}/plan.json", stdin=plan.encode())
    product.within("", "su", "ubuntu", "-s", "/bin/sh", "-c", keep, "-", f"{folder}/Q3 report (final) & notes.pdf", stdin=both)
    end = time.time() + 150
    while "Q3 report (final) & notes-Prepare O'Brien's letters" not in product.within("", "find", "/pipeline/finishedFolders", "-name", "*.pdf"):
        assert time.time() < end, product.log()[-1500:]
        time.sleep(3)

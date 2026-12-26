"""PlantUML server: diagrams as text or as a part of an address, in every format, with pieces from a machine inside. It has no login."""
import base64
import html
import json
import re
import urllib.parse
import zlib

SHOP = "O'Brien & Sons"
WORDS = "It's a < b, 50% off; today only: ../x, C:\\Program Files\\x, ${name}, <b>bold</b>. Select what you want from it."
ALPHABET = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_")

ORDER = f"""@startuml
title {SHOP}: how an order goes; 50% off
autonumber "<b>[00]"
actor "Ann O'Brien" as ann
participant "Shop (new)" as shop #LightBlue
database "goods; select * from goods" as goods
ann -> shop ++ : POST /orders?name=O'Brien&size=3 {{"what": "tea"}}
shop -> goods : select price from goods where name = 'Green tea'
note right: {WORDS}
alt price < 10 && size > 1
  goods --> shop : it's 7
else no such thing
  goods --> shop !! : //none//
end
shop -->> ann -- : <color:red>21 $</color> [[http://shop.example/orders?id=1 the order]]
== C:\\Program Files\\shop\\run.bat ==
ann -> ann : `rm old.txt`; $(date)
@enduml"""
CLASSES = """@startuml
package "com.example.shop" <<Rectangle>> {
  interface Runnable
  abstract class Goods<T extends Comparable<T>> {
    -String name = "O'Brien's tea; it's hot"
    #int price {readOnly}
    +{static} Goods<T> of(String name, int... prices)
    ~void delete() throws IOException
    .. queries ..
    +List<T> find("select * from goods where price < ?")
  }
  class Tea <<Entity>> #Moccasin
  enum Size {
    SMALL
    LARGE; it's big
  }
}
Runnable <|.. Tea
Goods <|-- Tea : it's a >
Tea "1" *-- "0..*" Size : has; may be null
Tea ..> java.lang.Runtime : exec()
note bottom of Tea : ../../conf/shop.xml
hide empty members
@enduml"""
KINDS = {
    "activity": "@startuml\nstart\nif (price < 10 & new?) then (yes)\n  :order; it's cheap;\n  fork\n    :write \"C:\\\\orders\\\\1.txt\";\n  fork again\n    :mail to ann@shop.example;\n  end fork\nelse (no)\n  :50% off;\nendif\nrepeat\n  :ask again;\nrepeat while (a < b; more?) is (yes) not (no)\nstop\n@enduml",
    "state": "@startuml\n[*] --> New\nNew : entry / it's new; print()\nstate Paid {\n  [*] -> Packed\n  Packed --> Sent : after(2 days) [size > 1] / send()\n}\nNew --> Paid : 21 $\nPaid --> [*]\n@enduml",
    "component": "@startuml\nnode \"10.213.0.7 (inside)\" as inside {\n  [Shop; it's new] as shop\n  database \"jdbc:postgresql://db.shop.example:5432/shop\" as db\n}\ncloud \"http://169.0.0.1/\" as out\nshop ..> db : select 1\nout --> shop : HTTPS; GET /../x\n@enduml",
    "use case": "@startuml\nleft to right direction\nactor :Ann O'Brien: as ann\nusecase (Buy tea; or not) as buy\nann --> buy\nbuy ..> (Pay) : <<include>>\n@enduml",
    "timing": "@startuml\nrobust \"Kettle; it's hot\" as K\nconcise \"Ann\" as A\n@0\nK is Cold\nA is Waiting\n@100\nK is Hot\nA is \"Drinking a < b\"\n@300\nK is {-}\n@enduml",
    "object": "@startuml\nobject \"order : Order\" as o {\n  name = \"O'Brien & Sons\"\n  total = 21 * 2; # not yet\n}\nmap \"prices\" as p {\n  Green tea => 7\n  Black tea => 5; it's cheap\n}\no --> p::Green\n@enduml",
    "json": "@startjson\n#highlight \"goods\" / \"0\" / \"name\"\n" + json.dumps({"shop": SHOP, "goods": [{"name": "Green tea", "price": 7, "note": WORDS}], "class": "java.lang.Object", "open": True, "none": None}, indent=1) + "\n@endjson",
    "yaml": "@startyaml\nshop: \"O'Brien & Sons\"\ngoods:\n  - name: Green tea\n    price: 7\n  - name: !tea Black tea\nscript: |\n  echo it is $(date)\n@endyaml",
    "mind map": "@startmindmap\n* O'Brien & Sons\n** Goods; it's all\n*** Green tea <&heart>\n*** a < b\n** People\n***_ ann@shop.example\nleft side\n** 50% off\n@endmindmap",
    "work": "@startwbs\n* Shop; it's new\n** Build\n***< Paint it\n***> `ls -la`\n** Open\n@endwbs",
    "plan": "@startgantt\nProject starts 2026-12-26\nsaturday are closed\n[Paint; it's blue] lasts 3 days\n[Open the shop] starts at [Paint; it's blue]'s end and lasts 1 day\n[Open the shop] is colored in LightGreen\n-- 50% off --\n[Sale] happens at [Open the shop]'s end\n@endgantt",
    "window": "@startsalt\n{+\n  Login; it's safe | \"O'Brien   \"\n  Password | \"****     \"\n  [Cancel] | [  <&check> OK  ]\n  ^a < b^ | (X) 50% off\n}\n@endsalt",
    "network": "@startnwdiag\nnwdiag {\n  network inside {\n    address = \"10.213.0.x/24\";\n    shop [address = \"10.213.0.7\", description = \"Shop; it's new\"];\n    db [address = \"10.213.0.8\", shape = database];\n  }\n}\n@endnwdiag",
    "tables": "@startchen\nentity GOODS {\n  Name : STRING <<key>>\n  Price : INTEGER\n}\nentity ORDERS {\n  Number <<key>>\n}\nrelationship HAS {\n  Size\n}\nGOODS -N- HAS\nHAS -1- ORDERS\n@endchen",
    "grammar": "@startebnf\ntitle O'Brien's words; it's short\nword = letter , { letter | digit | \"'\" } ;\nletter = \"a\" | \"b\" ;\n@endebnf",
    "pattern": "@startregex\n(it's|don't)\\s+[a-z]{2,4}\\.(txt|jsp)$\n@endregex",
    "picture": "@startditaa\n+--------+   +-------+\n|  Shop  +-->+  a<b  |\n| it's   |   | {d}   |\n+--------+   +-------+\n@endditaa",
}
STYLED = """@startuml
!theme {theme}
<style>
sequenceDiagram {{
  participant {{ BackgroundColor #EEF; FontName Helvetica; LineColor: blue }}
}}
</style>
skinparam {{
  sequenceMessageAlign center
  defaultFontName "DejaVu Sans"
}}
sprite $kettle [8x8/16] {{
 00000000
 0FFFFFF0
 0F0000F0
 0F0FF0F0
 0F0FF0F0
 0F0000F0
 0FFFFFF0
 00000000
}}
participant "<$kettle> Kettle; it's hot" as kettle
kettle -> kettle : <size:18>50% off</size> :coffee: <&heart>
@enduml"""
COUNTED = """@startuml
!$shop = "O'Brien & Sons"
!$goods = {"tea": {"price": 7, "sizes": ["small", "large"]}, "note": "it's a < b; 50% off"}
!function $total($price, $size=1)
  !if ($size > 2)
    !return %intval($price) * $size - 1
  !endif
  !return %intval($price) * $size
!endfunction
!procedure $sells($name, $size)
  note over shop : $name; %upper($name) x $size = $total($goods.tea.price, $size)
!endprocedure
title $shop, %date("yyyy"), %strlen($shop) letters, %version()
participant "%substr($shop, 0, 7)" as shop
$sells("Green tea", 3)
!$i = 0
!while $i < 3
  shop -> shop : number $i of %string($goods.tea.sizes)
  !$i = $i + 1
!endwhile
!foreach $size in $goods.tea.sizes
  shop -> shop : it's $size; %call_user_func("$total", 2, 2)
!endfor
!ifdef NOBODY
  shop -> nobody : never
!endif
note right : %get_json_keys($goods) and $goods.note
@enduml"""
MAP = """@startuml
!include <C4/C4_Container>
title Container diagram of O'Brien & Sons; it's new
Person(ann, "Ann O'Brien", "buys tea; 50% off")
System_Boundary(shop, "Shop") {
  Container(web, "Web", "Java, Spring", "Shows goods where a < b")
  ContainerDb(db, "Database", "PostgreSQL", "select * from goods")
}
Rel(ann, web, "Uses", "HTTPS")
Rel(web, db, "Reads", "jdbc:postgresql://db:5432/shop")
SHOW_LEGEND()
@enduml"""
COMMON = "!$company = \"O'Brien & Sons\"\n!procedure $ends()\n  footer It's from $company; 50% off\n!endprocedure\nskinparam backgroundColor #FEFEFE\n"
WHOLE = "@startuml\n!include http://shop.plantuml.example/common.iuml\nann -> shop : it's asked for; a < b\n$ends()\n@enduml\n\n@startuml\nbob -> shop : the second; it's his\n@enduml\n"


def packed(text):
    """The text as a part of an address, as the editor of PlantUML and all plugins for wikis write it."""
    deflate = zlib.compressobj(9, zlib.DEFLATED, -15)
    return base64.b64encode(deflate.compress(text.encode()) + deflate.flush()).decode().rstrip("=").translate(ALPHABET)


def use(product):
    files = {"common.iuml": COMMON, "order.puml": WHOLE, "goods.json": json.dumps({"goods": [{"name": "Green tea", "price": 7}, {"name": "it's black; a < b", "price": 5}]})}
    writes = 'while [ $# -gt 0 ]; do printf %s "$2" > "/usr/share/nginx/html/$1"; shift 2; done; exec nginx -g "daemon off;"'
    shop = product.machine("shop", "nginx:1.31.11-alpine-slim", "sh", "-c", writes, "sh", *(each for file in files.items() for each in file))
    # A company that draws what stands in its own Git server and its own wiki.
    product.start("plantuml/plantuml-server:jetty-v1.2026.10", 8080, ready="/", status=302, env={"PLANTUML_ALLOW_PRIVATE_URLS": "true", "PLANTUML_ALLOWLIST_URL": f"http://shop.plantuml.example/;http://{shop}/"})
    ann = product.user()

    def draws(text, says, form="svg", **more):
        """Draws the text, given in the address, and looks into the picture. In SVG a long text is in several pieces."""
        answer = ann.get(f"/{form}/{packed(text)}", **more)
        seen = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]*>", " ", answer.text)))
        for word in [says] if isinstance(says, str) else says:
            assert word in seen, (word, text[:200], seen[-1500:])
        return answer

    product.does("opens the editor, which draws while she types")
    ann.get(ann.get("/", expect=302).headers["Location"], says="<title>PlantUML")
    first = packed(ORDER)
    ann.get(f"/uml/{first}", says="Program Files")
    for item in ("emojis", "icons", "icons.svg", "themes"):
        ann.get(f"/ui-helper?request={item}")
    ann.get("/language", says="skinparam")
    assert ann.post("/coder", data=ORDER.encode(), headers={"Content-Type": "text/plain"}).text.strip()
    ann.get(f"/coder/{first}", says="how an order goes")
    ann.post("/form", form={"text": ORDER}, expect=(200, 302))
    ann.get(f"/map/{first}", says="shop.example/orders?id=1")
    ann.get(f"/check/{first}", says="3 participants")

    product.does("draws an order and the classes of a program")
    for text, words in ((ORDER, ("O'Brien", "50%", "select price from goods", "Program Files", "21 $")), (CLASSES, ("Goods", "O'Brien's tea", "delete()", "exec()"))):
        draws(text, words)
        assert ann.get(f"/png/{packed(text)}").body.startswith(b"\x89PNG")
    ann.get(f"/txt/{first}", says="how an order goes")

    product.does("draws everything else that it can")
    for kind, text in KINDS.items():
        answer = ann.get(f"/svg/{packed(text)}")
        assert "Syntax Error" not in answer.text and "An error has occured" not in answer.text and "Cannot find Graphviz" not in answer.text, (kind, answer.text[-1500:])

    product.does("gives it another look")
    themes = json.loads(ann.get("/ui-helper?request=themes").text)
    for theme in ("cerulean", "materia", themes[-1]):
        draws(STYLED.format(theme=theme), "it's hot")
    assert "50%" in ann.get(f"/dsvg/{packed(STYLED.format(theme='plain'))}").text

    product.does("lets the text count, choose and repeat")
    draws(COUNTED, ("GREEN TEA", "= 20", "number 2 of", "it's large; 4", "O'Brien"))
    draws(MAP, ("Ann O'Brien", "Spring", "Legend"))

    product.does("takes the picture away in every format")
    for form, begins in {"img": b"\x89PNG", "dpng": b"\x89PNG", "pdf": b"%PDF", "eps": b"%!PS", "epstext": b"%!PS", "base64": b"data:image/png;base64,iVBOR"}.items():
        answer = ann.get(f"/{form}/{first}")
        assert answer.body.startswith(begins), (form, answer.body[:60])
    two = "@startuml\nann -> shop : one\nnewpage\nbob -> shop : it's two\n@enduml"
    assert "it's two" in ann.get(f"/svg/1/{packed(two)}").text.replace("&#39;", "'")
    # Wikis and Git servers send the text itself, or write it as numbers.
    for form in ("svg", "png", "txt"):
        ann.post(f"/{form}/", data=KINDS["state"].encode(), headers={"Content-Type": "text/plain"})
    ann.get("/svg/~h" + ORDER.encode().hex(), says="Program Files")

    product.does("draws what lies on a machine inside")
    source = "http://shop.plantuml.example/order.puml"
    ann.get("/proxy?" + urllib.parse.urlencode({"src": source, "fmt": "svg"}), says="asked for")
    ann.get("/proxy?" + urllib.parse.urlencode({"src": source, "fmt": "svg", "idx": 1}), says="the second")
    draws("@startuml\n!include http://shop.plantuml.example/common.iuml\nann -> shop : it's my own\n$ends()\n@enduml", ("it's my own", "It's from O'Brien"))
    draws("@startuml\n!include http://shop.plantuml.example/order.puml!1\n@enduml", "the second")
    draws("@startuml\n!$all = %load_json(\"http://shop.plantuml.example/goods.json\")\n!foreach $one in $all.goods\n  shop -> shop : $one.name, $one.price\n!endfor\n@enduml", ("Green tea, 7", "it's black"))
    # For a whole picture it takes no number, for a piece of one it does. Finding 124: the agent cannot read a text that is packed into the address.
    ann.get("/proxy?" + urllib.parse.urlencode({"src": f"http://{shop}/order.puml", "fmt": "svg"}), expect=400)
    draws(f"@startuml\n!include http://{shop}/common.iuml\nann -> shop : by number\n$ends()\n@enduml", ("by number", "It's from O'Brien"))

    product.does("finds the text in a picture again")
    picture = ann.get(f"/png/{first}").body
    answer = ann.post("/metadata", files={"diagram": ("O'Brien & Sons; it's new.png", "image/png", picture)}, headers={"Accept": "application/json"})
    assert "how an order goes" in answer.json()["decoded"], answer.text[:900]

    product.does("says what is wrong with a text")
    draws("@startuml\nann -> shop : it's fine\nthis is; no 'line' of a diagram $(date)\n@enduml", "Syntax Error", expect=400)
    draws("@startuml\n!include http://nobody.plantuml.example/x.iuml\nann -> shop : a < b\n@enduml", "nobody.plantuml.example", expect=(200, 400))
    ann.get("/svg/SyfFKj2rKt3CoKnELR1Io4ZDoSa7000X", expect=(200, 400))
    ann.get("/nothing/here", expect=404)

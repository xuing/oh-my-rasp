"""Decides whether a vulnerability is one of Java code. The table of products is products.toml."""
import functools
import re
import tomllib
from pathlib import Path

TABLE = tomllib.loads((Path(__file__).parent / 'products.toml').read_text(encoding='utf-8'))


def _any(patterns):
    return re.compile('|'.join(f'(?:{pattern})' for pattern in patterns), re.I | re.A)


NOT_JAVA, ANYWHERE, JDK = _any(TABLE['not_java']), _any(TABLE['anywhere']), _any(TABLE['jdk'])
VENDORS = set(TABLE['vendors'])
SOME = {vendor: _any(patterns) for vendor, patterns in TABLE['some'].items()}
ONLY_IF = [(re.compile(name, re.I), re.compile(words, re.I)) for name, words in TABLE['only_if'].items()]
KNOWN_AS = [(line['name'], re.compile(line['pattern'], re.I | re.A)) for line in TABLE['known_as']]

LEGAL_FORM = re.compile(r'[,.]? *(software foundation|corporation|corp\.?|inc\.?|ltd\.?|llc|gmbh|co\.,? ltd\.?|systems?|project)$')

# Words of a description that only a flaw in Java code has.
JAVA_WORDS = re.compile(
    r'\.jspx?\b|\.jsf\b|\w\.(do|action)\b|\.java\b|[Ss]ervlets?\b|\bJSP\b|\bJVM\b|\bJava\b(?!\s*([Ss]cripts?\b|System (Web|Directory|Messaging|Calendar)))|\bJ2EE\b|\bJakarta EE\b|\bJNDI\b|\bJDBC\b|\bJMX\b|\bOGNL\b|\bSpEL\b'
    r'|\bSpring (Boot|Framework|Security|Cloud|MVC)\b|Apache Struts|Log4j|Fastjson|XStream|ysoserial(?!\.net)|MyBatis|Free[Mm]arker|\bGroovy\b|Tomcat|WebLogic|WebSphere|JBoss|Apache Axis|\bAxis2\b')
# Words that say the flawed code is in another language, whatever product carries it.
OTHER_LANGUAGE = re.compile(
    r'\.NET (SDK|library|Remoting)|Lucene\.N[Ee][Tt]|WordPress|\bPHP\b|\.php\d?\b|ASP\.NET|\.aspx?\b|\.ashx\b|\bDjango\b|\bFlask\b|\bNode\.js\b|\bnpm package|\bPython (package|library|module)|\bJoomla|\bDrupal|\bRuby on Rails|\bAndroid (app|application)|\bfor Android\b|\bApp\b.{0,30} on Android\b'
    r'|in JavaScript|JavaScript library|Prototype Pollution|\bjQuery\b|\bGo (package|module|library)\b|\bGolang\b|\bRust crate\b')
MEMORY_ERROR = re.compile(r'buffer (overflow|underflow|over-?read)|(heap|stack)[- ]based|heap[- ](overflow|corruption)|out[- ]of[- ]bounds (memory |heap |stack )?(read|write|access)|use[- ]after[- ]free|memory corruption|double free|format string|uninitiali[sz]ed (memory|variable)', re.I)
MEMORY_CWE = {119, 120, 121, 122, 123, 124, 125, 126, 127, 131, 134, 415, 416, 590, 761, 762, 763, 786, 787, 788, 805, 806, 822, 823, 824, 825, 908, 909}


def norm(vendor, product):
    vendor, product = ((text or '').lower().replace('_', ' ').replace('\\', '').strip() for text in (vendor, product))
    vendor = LEGAL_FORM.sub('', vendor).strip()
    return vendor + '|' + product.removeprefix(vendor + ' ').removeprefix(vendor.split(' ')[0] + ' ')


@functools.lru_cache(maxsize=None)
def kind(name):
    """'jdk', 'java', 'other' for what is known not to be Java, or '' for one "vendor|product"."""
    if JDK.search(name):
        return 'jdk'
    if NOT_JAVA.search(name):
        return 'other'
    vendor, product = name.split('|', 1)
    if vendor in VENDORS or vendor in SOME and SOME[vendor].search(product) or ANYWHERE.search(name):
        return 'java'
    return ''


# Words in names of products that also stand in descriptions of something else.
GENERIC = set("""access application automation binding build center client cloud communication communications control core data edge edition enterprise environment execution expansion exposure
    framework function integration loss management manager module monitor native network pack platform point policy process protection proxy retail security server service services sign single
    software suite support system systems virtual vulnerability world""".split())


def _named(name, text):
    """Whether the text speaks of this product."""
    words = {word for word in re.split(r'[^a-z0-9]+', name.split('|', 1)[1]) if len(word) > 3 and word not in GENERIC}
    text = text.lower()
    return any(word in text for word in words)


def of_record(main, others, text, cwes, exploited_as_java=False):
    """What a record is about: ('jdk' or 'java', product), or (None, the reason why it is left out).

    main: the products that the record names first; others: all that contain the flawed part, one "vendor|product" each."""
    java = [name for name in [*main, *others] if kind(name) == 'java']
    if any(kind(name) == 'jdk' for name in main):
        return 'jdk', next(name for name in main if kind(name) == 'jdk')
    shown = next((name for name in java if name in main), None) or next((name for name in java if _named(name, text)), None)
    java_words = JAVA_WORDS.search(text)
    if not shown and java and not java_words and not exploited_as_java:
        return None, 'a part that a Java product only carries'
    if not shown:
        if any(kind(name) == 'jdk' for name in others) and re.search(r'\bJ(ava|DK|RE)\b', text):
            return 'jdk', next(name for name in others if kind(name) == 'jdk')
        if any(kind(name) == 'other' for name in main) or not java_words and not exploited_as_java:
            return None, 'no sign of Java'
    if OTHER_LANGUAGE.search(text) and not (java_words and shown):
        return None, 'another language'
    if (cwes & MEMORY_CWE or MEMORY_ERROR.search(text)) and not java_words:
        return None, 'the native part of a Java product'
    for name, words in ONLY_IF:
        if shown and name.search(shown) and not words.search(text):
            return None, 'the part of a product that is not Java'
    return 'java', shown or next(iter([*main, *others]), '')


def by_name(text):
    """The product that a write-up's title names, or None when it is not Java."""
    for name, pattern in KNOWN_AS:
        if pattern.search(text):
            return name or None
    return None


def title_is_java(title):
    """For the title of an exploit, which has no product field."""
    return not NOT_JAVA.search('|' + title.lower()) and not OTHER_LANGUAGE.search(title) and bool(ANYWHERE.search(title) or JAVA_WORDS.search(title) or by_name(title))

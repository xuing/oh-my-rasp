"""The two labels of a vulnerability, from the CWE numbers and the words of its public description, in English or Chinese.

The cause is the first thing that went wrong. The operation is what the attacker's input ends up doing in the server,
which is what an agent inside the server could see. A pair of the two is a cell, and every cell has a card (cards.toml).
"""
import re


def _numbers(text):
    return {int(number) for number in text.split()}


def _words(pattern):
    return re.compile(pattern, re.I | re.A)


# Cause: what it means, its CWE numbers, the words that name it. The first cause that fits wins.
CAUSES = {
    'hostile code': ('The program was changed by an attacker before it was installed.', _numbers('506 507 510 511 912'),
        r'embedded malicious|trojan|supply[- ]chain (compromise|attack)|(contains?|containing|includes?) (a )?(malicious code|backdoor)(?! (account|user|password|credential))|后门'),
    'text run by the browser': ('Text from outside is sent to a browser that runs it as a script.', _numbers('79 80 81 83 84 85 86 87 116 644 692'),
        r'cross[- ]?site[- ]script|\bXSS\b|HTML injection|JavaScript injection|(web|malicious) script or HTML|inject.{0,30}\bHTML\b|跨站脚本|XSS'),
    'object rebuilt from data': ('Data from outside says which objects to build, and building them already does something.', _numbers('502'),
        r'deseriali[sz]|unmarshal|gadget chain|readObject|polymorphic typ|autotype|serialized (java )?(object|data|input)|insecure unserialize|反序列|fastjson漏洞'),
    'XML that loads something': ('An XML document names something outside itself, and the parser fetches it.', _numbers('611 827'),
        r'\bXXE\b|external (XML )?entit|XML (External|Entity) (Entity )?(Injection|Reference)|not (sufficiently )?validate an? .{0,40}XML document|XML实体|外部实体'),
    'text in a database query': ('Text from outside becomes a part of a query.', _numbers('89 564 943'),
        r'SQL[ -]?injection|\bHQL|\b(JQL|DQL) injection|\(DQL\) injection|NoSQL|SQL ?注入|\bsqli\b|(arbitrary|execute|inject\w*) (malicious )?SQL\b|blind SQL'),
    'text run as code': ('Text from outside is run as an expression, a template or a script, or names a class to load.', _numbers('95 96 97 114 426 427 470 494 917 1336'),
        r'expression language|\b(OGNL|SpEL|MVEL|JUEL|QLExpress|JXPath|Aviator(Script)?|Janino)\b|\b(Java ?)?EL (injection|expression)|template injection|\bSSTI\b|\bJNDI\b|\b(code|scripting|eval|expression) injection|dynamically evaluated|Groovy|sandbox|script security'
        r'|unsafe reflection|\bXSLT?\b|(arbitrary|malicious) (Java )?class|JDBC (connection )?(URL|string)|programming rights?|script macros?|(Velocity|FreeMarker|Freemarker|Thymeleaf) template|script(let)? console|BeanShell|\bbsh\b|表达式|模板注入|代码注入|JNDI|脚本执行'),
    'text in a system command': ('Text from outside becomes a part of a command for the operating system.', _numbers('77 78 88'),
        r'command[- ]?injection|\b(OS|shell|operating[- ]system) commands?|(shell|command[- ]line) (meta-?characters|arguments?)|argument (injection|parameters)|inject\w* arguments|命令注入|命令执行|执行命令'),
    'text in a directory or XML query': ('Text from outside becomes a part of an LDAP or XPath query.', _numbers('90 91 643 652'),
        r'(LDAP|XPath|XQuery)( query)? injection|LDAP注入|XPath注入'),
    'data picks an address': ('Data from outside says which server the program connects to.', _numbers('441 918'),
        r'\bSSRF\b|server[- ]side request forgery|external service interaction|服务端请求伪造|服务器端请求伪造|(port ?scan|scan .{0,30}ports?)'),
    'request forged through a browser': ('Another site makes the browser of a logged-in person send a request, or sends the browser somewhere.', _numbers('352 451 601 942 1021 1275 1385'),
        r'\bCSRF\b|\bXSRF\b|cross[- ]?site request forg|open redirect|(redirect|URL redirection).{0,60}(arbitrary|malicious|untrusted|external|phishing|attacker)|(arbitrary|malicious|untrusted|external).{0,40}redirect|clickjack|hijack (the authentication of|the click)|跨站请求伪造|重定向|URL跳转'),
    'data picks a file': ('Data from outside says which file is read, written or deleted.', _numbers('22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 59 61 73 99 434 641'),
        r'path[- ]traversal|directory[- ]traversal|traversal|(arbitrary|any|local) files?\b|zip[- ]?slip|(unrestricted|unauthenticated|dangerous).{0,20}upload|file[- ]?upload|upload.{0,40}(jsp|arbitrary|executable|webshell|malicious)|symlink|symbolic link|link following'
        r'|file inclusion|\.\./|\.\.\\|file[- ]?(read|upload|download)|\bLF[IR]\b|任意.{0,4}(读取|下载|上传)|文件(上传|读取|下载|包含|写入|删除)|任意文件|(目录|路径)(遍历|穿越)|上传漏洞|上传'),
    'check and use disagree': ('The check reads the same request in another way than the code behind it.', _numbers('41 42 43 46 50 51 52 53 55 57 172 173 176 177 178 179 180 183 184 185 187 289 436 444 551 625 647'),
        r'smuggl|request splitting|(double|multiple|trailing|extra).?slash|semicolon|matrix (parameter|variable)|case[- ]?(in)?sensitiv|parser differential|inconsistent interpretation|HTTP verb|(crafted|encoded|normali[sz]\w+).{0,30}(URL|URI|path).{0,60}bypass|bypass.{0,60}(encoded|normali[sz]ation)|权限绕过.{0,6}(分号|编码)'),
    'identity not proven': ('Nobody checks who is asking, or the proof can be made by anybody.', _numbers('259 288 290 294 295 296 297 298 299 300 302 303 304 305 306 307 308 322 323 345 346 347 350 358 384 521 565 603 613 620 640 645 798 836 921 1188 1390 1391 1392 1393'),
        r'authentication bypass|bypass\w*.{0,30}(authentication|login|log-?in)|without (any |proper |prior )?(authentication|authenticating|credentials|a password|logging in)|(improper|missing|lack of|insufficient|incorrect|weak|broken|no) (user )?authentication|session (fixation|hijack)|hijack\w* .{0,30}session|invalidat\w* .{0,30}session|hostname verif'
        r'|certificate[s]? (validation|verification|check)|(validat|verif|check)\w* .{0,30}(certificate|hostname|host name|host key|signature|identity)|unauthenticated (\w+ ){0,3}(servlet|endpoint|execution path)|signature (validation|verification|bypass|wrapping)|password reset|reset\w* .{0,20}password|spoof|impersonat|(default|blank|empty|null|weak|static|hard-?coded|hard-wired) (admin\w* |user ?name.{0,8} |account.{0,8} |(\w+ )?database )?(credential|password|account|login)'
        r'|hard[- ]?coded .{0,20}(key|secret|token)|brute[- ]force|lock ?out|未授权|未经授权|(认证|身份验证|登录|鉴权|身份认证|身份|逻辑)绕过|绕过(登录|认证)|默认(口令|密码|账|帐|用户|密钥)|弱口令|任意用户(登录|密码)?|硬编码|伪造|密码重置|login[- ]bypass|default[- ]login|\bunauth\b|unauth[- ]access|unauthori[sz]ed[- ]access( vulnerability)?$|anonymous (login|access)'),
    'permission not checked': ('The program knows who is asking and does not check what he may do.', _numbers('250 266 267 268 270 272 273 274 275 276 277 278 279 280 281 282 283 286 424 425 488 552 639 648 653 732 862 863 1220'),
        r'permission check|missing (authori[sz]ation|permission)|(improper|incorrect|missing|insufficient|broken|inadequate) (access control|authori[sz]ation|privilege|permission)|authori[sz]ation bypass|privilege escalation|escalat\w+ (of )?(their |his |own |its )?privilege|elevat\w+ (of )?privilege'
        r'|gain\w* (root|admin\w*|elevated|additional|extra|higher)( \w+)? ?(privilege|access|rights)|without (the )?(required |proper |necessary |appropriate |sufficient |having )?(permission|authori[sz]ation|privilege)|\bIDOR\b|insecure direct object|(bypass|circumvent)\w* .{0,40}(access|authori[sz]ation|permission|restriction|security)|越权|提权|权限|任意(用户)?(添加|创建)'),
    'too much work': ('Data from outside makes the program work, wait or fill its memory without end, or stops it with an error.', _numbers('190 191 193 248 369 401 404 405 407 409 410 459 476 606 617 674 703 730 754 755 770 771 772 774 775 776 789 833 834 835 1050 1176 1284 1325 1333 1339'),
        r'denial[- ]of[- ]service|\bDoS\b|infinite (loop|recursion)|lacks? (of )?rate[- ]limit|out[- ]of[- ]memory|OutOfMemory|(resource|memory|CPU|disk|connection|thread)( pool)? (exhaustion|consumption)|(excessive|uncontrolled|unbounded) (\w+ )?(CPU|memory|recursion|resource|allocation)|stack overflow|StackOverflow'
        r'|\bcrash|(become|becomes) unresponsive|(stop|cease)\w* responding|service outage|billion laughs|NullPointerException|null pointer|拒绝服务'),
    'memory error below Java': ('Native code writes or reads outside its memory.', _numbers('119 120 121 122 123 124 125 126 127 129 130 131 134 415 416 787 788 823 824 825 843 908 909 1257'),
        r'buffer (overflow|over-?read)|out[- ]of[- ]bounds (memory |heap )?(read|write|access)|integer overflow|heap (corruption|overflow)|use[- ]after[- ]free|memory corruption|format string|内存(破坏|溢出)|缓冲区溢出'),
    'weak cryptography': ('A secret can be guessed or computed because it is protected badly.', _numbers('261 310 320 321 324 325 326 327 328 329 330 331 335 336 337 338 340 341 342 343 353 354 385 757 759 760 780 916 1204 1240 1241'),
        r'cryptograph|\bcipher|(weak|weaker than expected|insecure|broken|risky|reversible) .{0,20}(encryption|encrypt|algorithm|hash|random)|insufficient(ly)? (random|entropy)|(predictable|guessable) .{0,20}(token|random|seed|password|identifier|value|session)|timing (attack|side|discrepancy)|side[- ]channel|padding (attack|oracle)|decrypt (passwords|messages|any)|(protocol|TLS|SSL) downgrade|downgrade attack|弱加密'),
    'secret in the open': ('A secret is stored, sent or shown where others can see it.', _numbers('201 202 203 204 205 208 209 210 211 212 213 214 215 219 226 256 257 260 311 312 313 315 316 317 318 319 359 497 522 523 524 525 526 527 530 532 538 540 548 549 598 614 1004 1230 1258'),
        r'information (disclosure|leak|exposure)|enumerat\w* (of )?(valid )?user|user(name)? enumeration|(disclos|leak|expos|reveal)\w* .{0,40}(information|data|credential|password|secret|token|key|path|user|content|detail|source)|(obtain|access|read|view|see|discover|determin|steal|retriev)\w* .{0,40}(sensitive|confidential|private|internal|password|credential|secret|source code|configuration|installation path|cookie|session)'
        r'|plain ?text|clear ?text|unencrypted|(password|credential|secret|token|key)s? .{0,40}(in|to) .{0,20}log|heap ?dump|stack ?trace|directory listing|(secure|httponly) (flag|attribute)|(without|missing|not set) .{0,20}(secure|httponly)|full path|actuator|(信息|源码)(泄露|泄漏)|敏感信息|泄露|泄漏|目录浏览'),
    'race': ('Something changes between the check and the use, or a temporary file is open to others.', _numbers('362 364 366 367 377 378 379 567 662 667 820 821'),
        r'race condition|TOCTOU|time[- ]of[- ]check|temporary (file|director)|条件竞争|concurren\w+ request'),
    'data changes a setting': ('Data from outside reaches a setting or a property that the program never meant to offer.', _numbers('15 454 472 913 915'),
        r'mass assignment|over-?posting|(modify|change|manipulat|overwrit|alter|set)\w* .{0,40}(settings?|configuration|properties|system propert|class ?loader|attributes?|parameters?)|配置(修改|篡改)'),
    'text in another format': ('Text from outside is written into a log, a header, a mail or a table, and breaks out of its place.', _numbers('93 113 115 117 138 140 147 149 150 1236'),
        r'(log|CSV|formula|header|e?-?mail|CRLF|XML|JSON|content|parameter|text) (injection|forging|pollution)|response splitting|inject\w* .{0,40}(headers?|log entries|formula|mail)|\binjection\b|注入'),
}
NOT_DISCLOSED = 'not disclosed'
NOT_SORTED = 'not sorted'
MEANING = {name: meaning for name, (meaning, _, _) in CAUSES.items()} | {
    NOT_DISCLOSED: 'The source says what an attacker gains and not which mistake allowed it.', NOT_SORTED: 'The script did not find out.'}

# These numbers say so little that the words of the description go first.
BROAD = {'text run as code': _numbers('94 98 829'), 'permission not checked': _numbers('264 269 284 285 668 669 749'), 'identity not proven': _numbers('255 287'), 'secret in the open': _numbers('200'),
         'too much work': _numbers('399 400'), 'text in another format': _numbers('74 75 707'), 'weak cryptography': _numbers('310')}
PATTERNS = [(name, _words(pattern)) for name, (_, _, pattern) in CAUSES.items()]

# Phrases that name no mistake: taken out before the words are looked at.
SAYS_NOTHING = _words(r'\((sub)?component: [^)]*\)|The exploit\w* (has been|is|was) [^.]*|[^.]*about this disclosure[^.]*|valid (login |user )?credentials|(low|high)[- ]privileged( \w+)? (attacker|user)s?|(attacker|user)s? with (low|high) privileges|potential security exposure|(Easily "?exploitable"?|Difficult to exploit) vulnerability.*|Successful attacks .*|CVSS [\d.]+ Base Score.*|IBM X-Force.*|(via|through|by|has|with) (unspecified|unknown|unidentified) (attack )?(vectors?|impact|means|methods?)( related to)?|NOTE:.*')
# How Oracle says that the program stops and that nothing else happens.
ONLY_STOPS = _words(r'\(Availability impacts?\)')
VAGUE = _words(r'unspecified (vulnerabilit|error|flaw)|(unspecified|unknown) (vectors?|impact|attack)|(Easily "?exploitable"?|Difficult to exploit) vulnerability|undisclosed (requests?|vulnerabilit)|multiple vulnerabilities in|could allow .{0,40}(attacker|user) to (execute arbitrary code|compromise)|(remote )?(code|command) execution|execut\w+ (of )?(arbitrary|remote|malicious|system) (java )?(code|commands?)|\bRCE\b|代码执行')

# Looser words, asked when nothing above fits.
LOOSE = [(name, _words(pattern)) for name, pattern in [
    ('text run by the browser', r'\bscript injection'),
    ('data picks a file', r'\bupload|file ?read|download\w* arbitrary|(directly )?(access|request)\w* .{0,30}(WEB-INF|META-INF)|file (type|extension)'),
    ('identity not proven', r'unauthori[sz]ed$|\bsession\b|(empty|blank|null) password|two-factor|multi-?factor|\b2FA\b|\bMFA\b|\bcaptcha\b|\btokens?\b .{0,40}(reus|expir|invalidat|revo)|log ?in|\bauthenticat(e|ion)\b .{0,40}(fail|incorrect|improper|not)|\bJWT\b|certificate'),
    ('permission not checked', r'unauthori[sz]ed|permission|privilege|(should|may|must) not |(change|reset) arbitrary (user )?passwords|not (properly )?(authori[sz]|restrict|enforc|limit)\w*|restrict|bypass|access control|\brights?\b|(another|other|arbitrary|any) users?\b|(delete|cancel|modify|edit|change|move|add|create|update)\w* (arbitrary|other|another|any|the) |身份|越权'),
    ('secret in the open', r'(sensitive|confidential|private) |disclos|stored locally|can be read|\bview\b|\bsee\b|\breveal|\bpasswords?\b|\bcredentials?\b|(obtain|read|get|gather|learn)\w* .{0,30}(information|names?|address|data|path)|\bcache|信息|download'),
    ('text run as code', r'class ?loader|(load|invok|instantiat)\w* .{0,40}class|\bMBeans?\b|\bRMI\b|\bscripts?\b'),
    ('too much work', r'\b(hang|loop|exhaust|slow|terminat|restart|unavailab|recurs|consum|stop)\w*\b|availability'),
    ('text in another format', r'line[- ]breaks?|\bCR\b|newline|non-printable|cache poison|control character|null bytes|falsify .{0,30}logs?|\bNUL\b'),
]]

# Operation: the words that name it. The first one that fits, of those that the cause can lead to, wins.
OPERATIONS = {
    'stored script in the browser': r'(?<!non[- ])\b(stored|persisted|persistent(ly)?|second[- ]order)\b[^.]{0,40}(\bXSS|cross|script|HTML)|(\bXSS|scripting)\b[^.]{0,20}(?<!non[- ])\b(stored|persistent)\b|存储型',
    'script built in the browser': r'\bDOM\b',
    'browser sent elsewhere': r'(?s:^(?!.*(\b[CX]SRF\b|cross[- ]?site request)).*(redirect|clickjack|\bi?frames?\b|phishing|重定向|URL跳转))',
    'JNDI lookup': r'\bJNDI\b|(LDAP|RMI) (lookup|URL)',
    'object built from data': r'deseriali[sz]|serialized (java )?object|unmarshal|readObject|反序列',
    'SQL query': r'\bSQL|\bHQL',
    'file uploaded': r'(unrestricted|arbitrary|malicious|unauthenticated|dangerous).{0,20}upload|upload\w* .{0,40}(arbitrary|malicious|dangerous|executable|crafted|JSP|WAR|webshell|files?)|file[- ]?upload|上传',
    'program started': r'command[- ]?injection|(OS|operating system|shell|system|arbitrary|root) commands?|execut\w+ (arbitrary |any )?(commands?|programs?|executables?)|command execution|命令(执行|注入)|执行命令',
    'code run in the JVM': r'\b(arbitrary|remote|malicious|injected|own) (java |groovy )?(code|scripts?)|code execution|\bRCE\b|script(ing)? console|execut\w+ .{0,30}(scripts?|code)|template injection|expression|sandbox|代码执行|远程执行|表达式|模板注入|getshell',
    'file deleted': r'(delet|remov)\w* .{0,30}(files?|director)|file deletion|文件删除',
    'file written': r'\b(writ|overwrit|replac|plant)\w* .{0,30}files?\b|creat\w* (arbitrary |new |malicious |any )?files|file (write|overwrite|creation)|zip[- ]?slip|文件写入',
    'file read': r'\b(read|access|obtain|view|download|disclos|retriev)\w* .{0,30}(files?\b|director|WEB-INF|source code)|file (read|download|access|disclosure|inclusion)|文件(读取|下载|包含)',
    'request to another server': r'\bSSRF\b|server[- ]side request forgery|请求伪造|(server|application|system|product|instance|service)( to)? (send|make|issue|initiat|open)\w* .{0,30}(requests?|connections?)|connect to an? (attacker|arbitrary)',
    'NoSQL query': r'NoSQL|Mongo|Elasticsearch quer|Cypher|\bCQL',
    'login passed': r'(bypass|circumvent)\w* .{0,40}(authenticat|login|log-?in|password)|authentication bypass|(gain|obtain)\w* .{0,30}(access|session)|hijack|impersonat|log ?in as|spoof|任意用户登录|登录绕过|(create|add)\w* .{0,30}(admin|user|account)',
    'resources used up': r'denial[- ]of[- ]service|\bDoS\b|infinite loop|out of memory|exhaustion|crash|拒绝服务',
    'secret shown': r'information (disclosure|leak|exposure)|(sensitive|confidential) (information|data)|disclos|leak|expos|credentials?|信息泄|敏感信息|泄露|泄漏',
    'setting changed': r'(modify|change|manipulat|overwrit|alter|set)\w* .{0,40}(settings?|configuration|properties|class ?loader|attributes?|parameters?)',
}
_OPERATIONS = [(name, _words(pattern)) for name, pattern in OPERATIONS.items()]
# What the agent holds back from a stranger. Connections stand apart, because nearly all of them go to a public address.
KEPT_FROM_STRANGERS = ['program started', 'code run in the JVM', 'object built from data', 'JNDI lookup', 'SQL query', 'file uploaded', 'file deleted', 'file written', 'file read']
BEHIND_A_CHECK = [*KEPT_FROM_STRANGERS, 'request to another server', 'setting changed', 'login passed', 'resources used up', 'secret shown']
# What a cause can lead to; the first entry is what it leads to when the description does not say.
LEADS_TO = {
    'hostile code': ['hostile code at work'],
    'text run by the browser': ['script in the browser', 'stored script in the browser', 'script built in the browser'],
    'object rebuilt from data': ['object built from data'],
    'XML that loads something': ['XML entity loaded'],
    'text in a database query': ['SQL query', 'NoSQL query'],
    'text in a system command': ['program started'],
    'text in a directory or XML query': ['LDAP or XPath query'],
    'text run as code': ['code run in the JVM', 'JNDI lookup'],
    'data picks an address': ['request to another server'],
    'request forged through a browser': ['browser sent elsewhere', *KEPT_FROM_STRANGERS],
    'data picks a file': ['file read', 'file uploaded', 'file written', 'file deleted'],
    'check and use disagree': ['forbidden action', *BEHIND_A_CHECK],
    'identity not proven': ['login passed', *BEHIND_A_CHECK],
    'permission not checked': ['forbidden action', *BEHIND_A_CHECK],
    'too much work': ['resources used up'],
    'memory error below Java': ['memory corrupted'],
    'weak cryptography': ['secret shown', 'login passed', 'code run in the JVM'],
    'secret in the open': ['secret shown', 'login passed'],
    'race': ['race won', 'login passed', 'file written', 'secret shown', 'resources used up'],
    'data changes a setting': ['setting changed', 'code run in the JVM', 'program started', 'file read', 'file written', 'resources used up', 'JNDI lookup'],
    'text in another format': ['text in another format'],
    NOT_DISCLOSED: ['not disclosed', *BEHIND_A_CHECK],
    NOT_SORTED: ['not disclosed', *BEHIND_A_CHECK],
}
OUTSIDE = 'outside a server'

APPLET = _words(r'in clients running sandboxed|\bapplets?\b|java web start|browser (java )?plug-?in|deployment toolkit|\bJNLP\b|/browser/|(?<![.\w])ActiveX')
SERVER_TOO = _words(r'be exploited by (using|supplying).{0,80}(web service|APIs)|applies to client and server|server[- ]side')
DESKTOP = _words(r'Burp Suite|IntelliJ IDEA|JetBrains (IDE|PyCharm)|Eclipse IDE|NetBeans|DBeaver|Ghidra|\bjadx\b|Android Studio|\d on Android\b|for Android allows|\bAndroid (SDK|and iOS)\b|matrix-android|android-gif|sentry-android|Minecraft|unquoted (service|search) path')


def cause(numbers, text):
    plain = SAYS_NOTHING.sub(' ', text)
    # CWE-94 stands on nearly everything that ends in "code execution". It counts when the words name a language as well.
    if 94 in numbers and dict(PATTERNS)['text run as code'].search(plain):
        numbers = numbers | {95}
    for name, (_, own, _) in CAUSES.items():
        if numbers & own:
            return name
    for name, pattern in PATTERNS:
        if pattern.search(plain):
            return name
    if VAGUE.search(text):
        return NOT_DISCLOSED
    for name, broad in BROAD.items():
        if numbers & broad:
            return name
    for name, pattern in LOOSE:
        if pattern.search(plain):
            return name
    return NOT_SORTED


def operation(why, text, title=''):
    """The title counts first: a description often goes on to say what an attacker could do in the end."""
    if (APPLET.search(title + text) and not SERVER_TOO.search(text)) or DESKTOP.search(title + text):
        return OUTSIDE
    possible = LEADS_TO[why]
    if ONLY_STOPS.search(text) and 'resources used up' in possible:
        return 'resources used up'
    for words in (title, SAYS_NOTHING.sub(' ', text)):
        for name, pattern in _OPERATIONS:
            if name in possible and pattern.search(words):
                return name
    return possible[0]


def cells():
    """Every pair that the script can give."""
    return {(why, what) for why, possible in LEADS_TO.items() for what in [*possible, OUTSIDE]}

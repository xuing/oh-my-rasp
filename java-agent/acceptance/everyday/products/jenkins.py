"""Jenkins: set up with its wizard, then scripts, pipelines, build machines, the company's directory, and a plugin."""
import io
import json
import re
import subprocess
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

IMAGE = "jenkins/jenkins:2.580.3-lts-jdk21"
PLUGINS = ["workflow-aggregator", "git", "github", "ssh-slaves", "ldap", "matrix-auth", "mailer", "pipeline-stage-view", "timestamper"]
UPLOADED = "https://updates.jenkins.io/download/plugins/greenballs/1.15.1/greenballs.hpi"
FLOW = "org.jenkinsci.plugins.workflow.job.WorkflowJob"
PIPELINE = """pipeline {
  agent any
  parameters { string(name: 'WHO', defaultValue: 'world', description: 'Whom to greet') }
  stages {
    stage('Build') { steps { sh 'echo "hello $WHO"; uname -a; date > made.txt' } }
    stage('Test') { steps { script { def n = 6 * 7; echo "answer ${n} for ${params.WHO}" } } }
  }
  post { always { archiveArtifacts artifacts: '*.txt' } }
}
"""
FROM_GIT = "node('linux') { checkout scm; sh 'cat greeting.txt; ls -la; hostname' }\n"
TIDY = "git clean -fdx\ngit gc --auto\n./tidy.sh"
ON_PUSH = f"""pipeline {{
  agent {{ label 'built-in' }}
  triggers {{ githubPush() }}
  stages {{ stage('Tidy') {{ steps {{ sh '''{TIDY}''' }} }} }}
}}
"""
PUSHED = ("Add git clean -fdx to the build", "git gc --auto")
CODE = """package company;
@hudson.Extension
public class Greeting implements hudson.model.RootAction {
  public String getIconFileName() { return "symbol-cafe"; }
  public String getDisplayName() { return "It's open today"; }
  public String getUrlName() { return "greeting"; }
}
"""
VIEW = """<?jelly escape-by-default='true'?>
<j:jelly xmlns:j="jelly:core" xmlns:l="/lib/layout"><l:layout title="${it.displayName}"><l:main-panel><p>${it.displayName}: ${1 + 1} cups</p></l:main-panel></l:layout></j:jelly>
"""
ABOUT = """Manifest-Version: 1.0
Group-Id: com.company
Short-Name: greeting
Extension-Name: greeting
Long-Name: Greeting of O'Brien & Sons
Plugin-Version: 1.0
Jenkins-Version: 2.479.1
Support-Dynamic-Loading: true
"""

DATED = """<?xml version="1.1" encoding="UTF-8"?>
<project>
  <description>Writes down the day</description>
  <assignedNode>built-in</assignedNode>
  <canRoam>false</canRoam>
  <builders>
    <hudson.tasks.Shell><command>#!/bin/bash -e
echo "dated $(date +%F)" &gt; dated.txt
for each in *.txt; do echo "$each has $(wc -l &lt; "$each") line"; done
echo all done</command></hudson.tasks.Shell>
  </builders>
</project>
"""

# What a robot sends that keeps the jobs of the company in files, another word for one in there, and what each of them says at its end.
ROBOT = {
    "cups": ("""<?xml version="1.0" encoding="utf-8"?>
<project><description>Made by a robot</description><assignedNode>built-in</assignedNode><canRoam>false</canRoam><builders><hudson.tasks.Shell><command>#!/bin/bash -e
rm -f *.txt
for each in one two; do echo "$each cup" &gt; "$each.txt"; done
for each in *.txt; do mv "$each" "$(basename "$each" .txt)-$(date +%Y).txt"; done
echo "$(ls | wc -l) files are done"</command></hudson.tasks.Shell></builders></project>""", b"cup", b"mug", "2 files are done"),
    "greets": ("""<?xml version="1.0" encoding="utf-8"?>
<flow-definition><definition class="org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition"><script>node('built-in') {
  def who = sh(returnStdout: true, script: 'echo fry').trim()
  echo "it's ${who.toUpperCase()}; ${who.length()} letters"
}</script><sandbox>true</sandbox></definition></flow-definition>""", b"fry", b"amy", "; 3 letters")}


def login(product, name, password):
    user = product.user()
    hidden = re.search('name="Jenkins-Crumb" type="hidden" value="([^"]+)"', user.get("/login").text)[1]
    user.post("/j_spring_security_check", form={"j_username": name, "j_password": password, "from": "/", "Jenkins-Crumb": hidden, "Submit": ""}, expect=302)
    # Jenkins wants to see this with everything that changes something. Right after a start its pages come without one.
    for _ in range(60):
        if crumb := re.search('data-crumb-value="([^"]+)"', user.get("/", expect=(200, 403)).text):
            user.headers["Jenkins-Crumb"] = crumb[1]
            return user
        time.sleep(1)
    raise AssertionError("no page of Jenkins says what it wants to see")


def submit(user, path, form, expect=302, says=""):
    """Sends a form as the pages of Jenkins do: each field by itself, and all of them in one text."""
    plain = {name: value if isinstance(value, str) else "on" for name, value in form.items() if value}
    return user.post(path, form={**plain, "json": json.dumps(form), "Submit": "Save"}, expect=expect, says=says)


def a(kind, **fields):
    """One of several things that a form lets somebody choose. The page sends the name of its class."""
    return {"stapler-class": kind, "$class": kind, **fields}


def job(user, name, kind, form):
    submit(user, "/view/all/createItem", {"name": name, "mode": kind})
    submit(user, f"/job/{name}/configSubmit", {"enable": True, "description": "For O'Brien & Sons: a < b, 50% off; <b>today</b>", "properties": {"stapler-class-bag": "true"}, **form})


def build(product, user, name, says, **parameters):
    """Starts the job, waits for its end, and returns its number."""
    number = user.get(f"/job/{name}/api/json").json()["nextBuildNumber"]
    if parameters:
        submit(user, f"/job/{name}/build?delay=0sec", {"parameter": [{"name": key, "value": value} for key, value in parameters.items()]}, expect=(201, 302, 303))
    else:
        user.post(f"/job/{name}/build?delay=0sec", expect=(201, 302))
    return finished(product, user, name, number, says)


def finished(product, user, name, number, says):
    """Waits for the end of a build, and returns its number."""
    for _ in range(120):
        done = user.get(f"/job/{name}/{number}/api/json", expect=(200, 404))
        if done.status == 200 and not done.json()["building"]:  # A pipeline may have a result before its last step is over.
            break
        product.pause(1)
    text = user.get(f"/job/{name}/{number}/consoleText", says=says).text
    assert done.json()["result"] == "SUCCESS", text[-600:]
    return number


def readable(file):
    file.mode = 0o755 if file.isdir() else 0o644
    return file


def repository():
    """The last commit of a git repository, and what a plain web server offers of it: after the first commit, and after each push."""
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder, "work")
        work.mkdir()
        (work / "Jenkinsfile").write_text(FROM_GIT)
        (work / "release.Jenkinsfile").write_text(ON_PUSH)
        (work / "greeting.txt").write_text("good morning, O'Brien & Sons\n")
        git = ["git", "-c", "user.name=company", "-c", "user.email=dev@company.example", "-c", "init.defaultBranch=main"]
        subprocess.run([*git, "init", "-q"], cwd=work, check=True)
        for cups, message in enumerate(("First", *PUSHED)):
            (work / "tidy.sh").write_text(f"#!/bin/sh\ncat greeting.txt\necho {cups} cups\n")
            (work / "tidy.sh").chmod(0o755)
            subprocess.run([*git, "add", "."], cwd=work, check=True)
            subprocess.run([*git, "commit", "-q", "-m", message], cwd=work, check=True)
            subprocess.run([*git, "clone", "-q", "--bare", str(work), f"{folder}/{cups}/shop.git"], check=True)
            subprocess.run([*git, "update-server-info"], cwd=f"{folder}/{cups}/shop.git", check=True)
            packed = io.BytesIO()
            with tarfile.open(fileobj=packed, mode="w") as tar:
                tar.add(f"{folder}/{cups}/shop.git", "shop.git", filter=readable)
            yield subprocess.run([*git, "rev-parse", "HEAD"], cwd=work, check=True, capture_output=True, text=True).stdout.strip(), packed.getvalue()


def push(message, before, after):
    """What GitHub tells when somebody pushed."""
    place, leela = "http://git.jenkins.example/company/shop", {"name": "Turanga Leela", "email": "leela@company.example", "username": "leela"}
    commit = {"id": after, "distinct": True, "message": message, "timestamp": "2026-12-26T09:00:00+09:00", "url": f"{place}/commit/{after}", "author": leela, "committer": leela, "added": [], "removed": [], "modified": ["tidy.sh"]}
    return {"ref": "refs/heads/main", "before": before, "after": after, "created": False, "deleted": False, "forced": False, "base_ref": None, "compare": f"{place}/compare/{before[:12]}...{after[:12]}",
            "repository": {"id": 1, "name": "shop", "full_name": "company/shop", "private": True, "html_url": place, "url": place, "clone_url": place + ".git", "ssh_url": "git@git.jenkins.example:company/shop.git",
                           "default_branch": "main", "owner": {"name": "company", "login": "company"}},
            "pusher": {"name": "leela", "email": leela["email"]}, "sender": {"login": "leela", "id": 2}, "commits": [commit], "head_commit": commit}


def key():
    with tempfile.TemporaryDirectory() as folder:
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "jenkins", "-f", f"{folder}/key"], check=True)
        return Path(folder, "key").read_text(), Path(folder, "key.pub").read_text().strip()


def use(product):
    plugin = urllib.request.urlopen(UPLOADED, timeout=60).read()
    private, public = key()
    source = product.machine("git", "nginx:1.31.11-alpine-slim")
    states = list(repository())
    offer = ("sh", "-c", "mkdir -p /usr/share/nginx/html/company && tar x -C /usr/share/nginx/html/company")
    product.within("git", *offer, stdin=states[0][1])
    builder = product.machine("builder", "jenkins/ssh-agent:9.11.0-alpine-jdk21", env={"JENKINS_AGENT_SSH_PUBKEY": public})
    directory = product.machine("ldap", "rroemhild/test-openldap:2.1")
    product.start(IMAGE, 8080, java="JAVA_OPTS", ready="/login", options=("--restart=on-failure",))

    # It fetches nearly a hundred plugins, and how long that takes is up to the Internet.
    product.does("is set up with its wizard", seconds=900)
    admin = login(product, "admin", product.within("", "cat", "/var/jenkins_home/secrets/initialAdminPassword").strip())
    admin.get("/updateCenter/connectionStatus?siteId=default", says="ok")
    admin.get("/setupWizard/platformPluginList", says="workflow-aggregator")
    admin.post("/pluginManager/installPlugins", data={"dynamicLoad": True, "plugins": PLUGINS}, says="ok")
    # The page of the wizard waits for the state, too: after the last plugin Jenkins loads them all, and before that it knows none of their kinds of jobs.
    while (now := admin.get("/updateCenter/installStatus").json()["data"])["state"] == "INITIAL_PLUGINS_INSTALLING" or any(job["installStatus"] in ("Pending", "Installing") for job in now["jobs"]):
        product.pause(2)
    bad = [job for job in now["jobs"] if job["installStatus"] not in ("Success", "SuccessButRequiresRestart")]
    assert not bad, bad
    submit(admin, "/setupWizard/createAdminUser", {"username": "ann", "password1": "company-1", "password2": "company-1", "fullname": "Ann O'Brien", "email": "ann@company.example"}, expect=200, says="ok")
    admin = login(product, "ann", "company-1")
    submit(admin, "/setupWizard/configureInstance", {"rootUrl": admin.base + "/"}, expect=200, says="ok")
    admin.post("/setupWizard/completeInstall", says="ok")
    admin = login(product, "ann", "company-1")

    product.does("runs a script in its console")
    submit(admin, "/manage/script", {"script": "println 'hello'.toUpperCase()\nprintln 'date'.execute().text\nprintln Jenkins.get().pluginManager.plugins.collect { it.shortName }.sort()"}, expect=200, says="HELLO")

    product.does("runs a pipeline")
    job(admin, "pipeline", FLOW, {"definition": a("org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition", script=PIPELINE, sandbox=True)})
    build(product, admin, "pipeline", "answer 42")
    number = build(product, admin, "pipeline", "O'Brien & Sons; a < b ${HOME} ../etc", WHO="O'Brien & Sons; a < b ${HOME} ../etc")
    admin.get(f"/job/pipeline/{number}/artifact/made.txt", says=":")

    product.does("gets a machine that builds")
    for name, host in (("by-number", builder), ("by-name", "builder.jenkins.example")):
        kind = "com.cloudbees.jenkins.plugins.sshcredentials.impl.BasicSSHUserPrivateKey"
        submit(admin, "/manage/credentials/store/system/domain/_/createCredentials", {"": "1", "credentials": a(kind, scope="GLOBAL", id=name, description="", username="jenkins", usernameSecret=False, passphrase="",
               privateKeySource=a(kind + "$DirectEntryPrivateKeySource", privateKey=private))})
        submit(admin, "/computer/createItem", {"name": name, "mode": "hudson.slaves.DumbSlave"}, expect=(200, 302))
        submit(admin, "/computer/doCreateItem", {"name": name, "type": "hudson.slaves.DumbSlave", "nodeDescription": "In the cellar", "numExecutors": "1", "remoteFS": f"/home/jenkins/{name}", "labelString": "linux", "mode": "NORMAL",
               "launcher": a("hudson.plugins.sshslaves.SSHLauncher", host=host, credentialsId=name, port="22", launchTimeoutSeconds="60", maxNumRetries="3", retryWaitTime="5", javaPath="/opt/java/openjdk/bin/java", jvmOptions="",
                             prefixStartSlaveCmd="", suffixStartSlaveCmd="", workDir="", tcpNoDelay=True, sshHostKeyVerificationStrategy=a("hudson.plugins.sshslaves.verifiers.NonVerifyingKeyVerificationStrategy")),
               "retentionStrategy": a("hudson.slaves.RetentionStrategy$Always"), "nodeProperties": {"stapler-class-bag": "true"}})
        log = f"/computer/{name}/logText/progressiveText?start=0"
        for _ in range(60):
            if "Agent successfully connected" in admin.get(log).text:
                break
            product.pause(1)
        admin.get(log, says="Agent successfully connected")

    # Git reads /etc/gitconfig, and minutes ago somebody started the pipeline with a text that ends in ../etc.
    product.does("builds what is in a repository of the company")
    for name, host in (("git-by-number", source), ("git-by-name", "git.jenkins.example")):
        url = f"http://{host}/company/shop.git"
        admin.post("/job/pipeline/descriptorByName/hudson.plugins.git.UserRemoteConfig/checkUrl", form={"value": url, "credentialsId": ""}, says="<div")
        scm = a("hudson.plugins.git.GitSCM", userRemoteConfigs={"url": url, "credentialsId": "", "name": "", "refspec": ""}, branches={"name": "*/main"}, browser=a("hudson.plugins.git.browser.GithubWeb", repoUrl=""))
        job(admin, name, FLOW, {"definition": a("org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition", scm=scm, scriptPath="Jenkinsfile", lightweight=False)})
        build(product, admin, name, "good morning, O'Brien")

    product.does("runs a script of the shell with what somebody fills in, and once each minute")
    parameters = {"specified": True, "parameterDefinitions": [a("hudson.model.StringParameterDefinition", name="TEXT", defaultValue="C:\\Program Files\\x", description="", trim=False)]}
    job(admin, "shell", "hudson.model.FreeStyleProject", {"properties": {"stapler-class-bag": "true", "hudson-model-ParametersDefinitionProperty": parameters}, "scm": a("hudson.scm.NullSCM", value="0"),
        "hudson-triggers-TimerTrigger": {"spec": "* * * * *"}, "builder": a("hudson.tasks.Shell", command="#!/bin/bash\necho \"text: $TEXT\"\nfor i in 1 2 3; do echo $i; done | sort -r > list.txt; cat list.txt", unstableReturn=""),
        "publisher": a("hudson.tasks.ArtifactArchiver", artifacts="*.txt", excludes="", allowEmptyArchive=False, onlyIfSuccessful=False, fingerprint=False, defaultExcludes=True, caseSensitive=True, followSymlinks=True)})
    build(product, admin, "shell", "text: SELECT * FROM a; ../b `x` $(y)", TEXT="SELECT * FROM a; ../b `x` $(y)")
    # Without a machine of its own for that, Jenkins runs the scripts itself.
    job(admin, "nightly", "hudson.model.FreeStyleProject", {"hasSlaveAffinity": True, "label": "built-in", "scm": a("hudson.scm.NullSCM", value="0"), "hudson-triggers-TimerTrigger": {"spec": "* * * * *"},
        "builder": [a("hudson.tasks.Shell", command="#!/bin/bash -e\ncd \"$WORKSPACE\"\nfor each in *.old; do [ -e \"$each\" ] && rm -- \"$each\"; done\necho \"swept $(date +%F)\" | tee swept.txt", unstableReturn=""),
                    a("hudson.tasks.Shell", command="mkdir -p out && tar -czf out/swept.tgz swept.txt\nls -l out | awk '{ print $NF }'\necho all done", unstableReturn="")]})
    assert "Building on the built-in node" in admin.get(f"/job/nightly/{build(product, admin, 'nightly', 'all done')}/consoleText").text, "another machine did the work"
    before = {name: admin.get(f"/job/{name}/api/json").json()["nextBuildNumber"] for name in ("shell", "nightly")}
    product.pause(65)
    for name, number in before.items():
        assert admin.get(f"/job/{name}/api/json").json()["nextBuildNumber"] > number, f"the clock did not start {name}"

    product.does("gets a plugin that its administrator has as a file")
    admin.ask("POST", "/manage/pluginManager/uploadPlugin", files={"name": ("greenballs.hpi", "application/octet-stream", plugin), "pluginUrl": ""}, expect=302)
    for _ in range(30):
        if "greenballs" in admin.get("/pluginManager/api/json?depth=1").text:
            break
        product.pause(1)
    admin.get("/pluginManager/api/json?depth=1", says="greenballs")

    product.does("gets a plugin that the company wrote")
    made = product.compiled({"Greeting.java": CODE}, "/var/jenkins_home/war/WEB-INF/lib/*.jar")
    code = product.packed({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", "index.jelly": "<div>Says hello, and what's new</div>\n", "company/Greeting/index.jelly": VIEW, **made})
    brought = product.packed({"META-INF/MANIFEST.MF": ABOUT, "META-INF/maven/com.company/greeting/pom.properties": "version=1.0\n", "WEB-INF/licenses.xml": "<dependencies/>\n", "WEB-INF/lib/greeting.jar": code, "help.html": "<div>It's open</div>\n"})
    admin.ask("POST", "/manage/pluginManager/uploadPlugin", files={"name": ("greeting.hpi", "application/octet-stream", brought), "pluginUrl": ""}, expect=302)
    while admin.get("/greeting/", expect=(200, 404)).status != 200:
        product.pause(1)
    admin.get("/greeting/", says="2 cups")
    admin.get("/plugin/greeting/help.html", says="It's open")

    # The request that opens the connection has her password, and nothing that comes through it says again who she is.
    product.does("is told what to do by the command line on her machine at home")
    product.machine("home", IMAGE, "infinity", options=("--network", "ohmyrasp-everyday-outside", "--entrypoint", "sleep"))
    product.within("home", "curl", "-sSfo", "/tmp/jenkins-cli.jar", product.base + "/jnlpJars/jenkins-cli.jar")

    def types(*command, stdin=b"", says=""):
        said = product.within("home", "java", "-jar", "/tmp/jenkins-cli.jar", "-s", product.base + "/", "-auth", "ann:company-1", *command, stdin=stdin, seconds=1)
        assert says in said, (command, said[-1500:])

    types("create-job", "dated", stdin=DATED.encode())
    types("build", "dated", "-s", "-v", says="all done")
    types("groovy", "=", stdin=b"import jenkins.model.Jenkins\ndef jobs = Jenkins.get().items.findAll { it.name.startsWith('dat') }\nprintln \"There is ${jobs.size()} job: ${jobs*.name.join(', ')}\"\n", says="There is 1 job: dated")
    words = product.packed({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", "index.jelly": "<div>Says goodbye</div>\n"})
    types("install-plugin", "=", "-deploy", stdin=product.packed({"META-INF/MANIFEST.MF": ABOUT.replace("Greeting", "Farewell").replace("greeting", "farewell"), "WEB-INF/licenses.xml": "<dependencies/>\n",
        "WEB-INF/lib/farewell.jar": words, "help.html": "<div>Come again, it's nice</div>\n"}))
    admin.get("/plugin/farewell/help.html", says="Come again")

    product.does("asks the directory of the company who may log in")
    for host in (directory, "ldap.jenkins.example"):
        server = f"ldap://{host}:10389"
        admin.post("/manage/descriptorByName/jenkins.security.plugins.ldap.LDAPConfiguration/checkServer", form={"value": server, "managerDN": "", "managerPasswordSecret": "", "rootDN": "dc=planetexpress,dc=com"}, says="<div")
        realm = a("hudson.security.LDAPSecurityRealm", disableMailAddressResolver=False, disableRolePrefixing=True, userIdStrategy=a("jenkins.model.IdStrategy$CaseInsensitive"), groupIdStrategy=a("jenkins.model.IdStrategy$CaseInsensitive"),
                  configurations={"server": server, "rootDN": "dc=planetexpress,dc=com", "inhibitInferRootDN": False, "userSearchBase": "ou=people", "userSearch": "(&(objectClass=inetOrgPerson)(uid={0}))", "groupSearchBase": "", "groupSearchFilter": "",
                                  "groupMembershipStrategy": a("jenkins.security.plugins.ldap.FromGroupSearchLDAPGroupMembershipStrategy", value="0", filter=""), "managerDN": "cn=admin,dc=planetexpress,dc=com",
                                  "managerPasswordSecret": "GoodNewsEveryone", "displayNameAttributeName": "cn", "mailAddressAttributeName": "mail", "ignoreIfUnavailable": False})
        # The name of the person stands in a filter, and it holds equals signs.
        admin.post("/manage/descriptorByName/hudson.security.LDAPSecurityRealm/validate", data={"securityRealm": realm, "testUser": "fry", "testPassword": "fry"}, says="fry")
    submit(admin, "/manage/configureSecurity/configure", {"securityRealm": realm, "authorizationStrategy": a("hudson.security.FullControlOnceLoggedInAuthorizationStrategy", allowAnonymousRead=False),
           "markupFormatter": a("hudson.markup.EscapedMarkupFormatter"), "slaveAgentPort": {"type": "fixed", "value": "50000"}, "crumbIssuer": a("hudson.security.csrf.DefaultCrumbIssuer")})

    product.does("lets somebody else in, who mistypes the password first, and starts a build")
    stranger = product.user()
    hidden = re.search('name="Jenkins-Crumb" type="hidden" value="([^"]+)"', stranger.get("/login").text)[1]
    stranger.post("/j_spring_security_check", form={"j_username": "fry", "j_password": "fly", "from": "/", "Jenkins-Crumb": hidden, "Submit": ""}, expect=302)
    stranger.get("/job/shell/", expect=403)
    user = login(product, "fry", "fry")
    build(product, user, "shell", "text: ${TEXT} && <i>50%</i>", TEXT="${TEXT} && <i>50%</i>")
    for page in ("/", "/view/all/builds", "/job/pipeline/2/console", "/job/pipeline/wfapi/runs", "/job/pipeline/2/replay/", "/job/shell/lastBuild/", "/job/shell/ws/", "/computer/"):
        user.get(page, says="</html>" if "wfapi" not in page else "SUCCESS")

    product.does("answers a program that has a token")
    token = user.post("/user/fry/descriptorByName/jenkins.security.ApiTokenProperty/generateNewToken", form={"newTokenName": "my laptop"}).json()["data"]["tokenValue"]
    program = product.program(f"fry:{token}")
    program.post("/createItem?name=copied", data=program.get("/job/shell/config.xml").body, headers={"Content-Type": "application/xml"})
    program.post("/scriptText", form={"script": "println Jenkins.get().items.collect { it.name }"}, says="copied")
    program.post("/job/copied/doDelete", expect=302)
    # The texts in quotes in these scripts hold commands and calls. Jenkins gives a job back with other signs for the quotes.
    for name, (text, word, other, says) in ROBOT.items():
        sent = text.encode()
        for made in (name, name + "-again"):
            program.post(f"/createItem?name={made}", data=sent, headers={"Content-Type": "application/xml"})
            program.post(f"/job/{made}/build", expect=201)
            finished(product, program, made, 1, says)
            sent = program.get(f"/job/{made}/config.xml").body.replace(word, other)
    program.get("/api/json?tree=jobs[name,lastBuild[number,result]]", says="git-by-name")
    user.get("/logout", expect=302)
    user.get("/job/shell/", expect=403)

    # Whoever changes a build names its commands in the message, and the script that it calls is among the files that he changed. That arrives right before the build.
    # Jenkins starts again first, so whoever made the jobs is long gone.
    product.does("starts again, hears what somebody pushed, and builds on its own machine")
    scm = a("hudson.plugins.git.GitSCM", userRemoteConfigs={"url": "http://git.jenkins.example/company/shop.git", "credentialsId": "", "name": "", "refspec": ""}, branches={"name": "*/main"})
    job(admin, "tidy", "hudson.model.FreeStyleProject", {"hasSlaveAffinity": True, "label": "built-in", "scm": {"value": "1", **scm}, "com-cloudbees-jenkins-GitHubPushTrigger": {"stapler-class-bag": "true"},
        "builder": a("hudson.tasks.Shell", command=TIDY, unstableReturn="")})
    # One pipeline is a file in the repository, and one she types into the page. From the first run Jenkins knows that a push starts them.
    typed = ON_PUSH.replace("steps { ", "steps { git url: 'http://git.jenkins.example/company/shop.git', branch: 'main'\n    ")
    job(admin, "release", FLOW, {"definition": a("org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition", scm=scm, scriptPath="release.Jenkinsfile", lightweight=False)})
    job(admin, "typed", FLOW, {"definition": a("org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition", script=product.typed(typed), sandbox=True)})
    for name in ("release", "typed"):
        build(product, admin, name, "0 cups")
    admin.post("/safeRestart", expect=(200, 302))
    product.wait("/login", 503)
    product.wait("/login")
    user = login(product, "fry", "fry")
    github = product.program(User_Agent="GitHub-Hookshot/2b1e4f0", X_GitHub_Event="push")
    for cups, message in enumerate(PUSHED, 1):
        product.within("git", *offer, stdin=states[cups][1])
        github.post("/github-webhook/", data=push(message, states[cups - 1][0], states[cups][0]))
        for name, number in (("tidy", cups), ("release", cups + 1), ("typed", cups + 1)):
            assert f'Commit message: "{message}"' in user.get(f"/job/{name}/{finished(product, user, name, number, f'{cups} cups')}/consoleText").text, f"{name} did not build what was pushed"

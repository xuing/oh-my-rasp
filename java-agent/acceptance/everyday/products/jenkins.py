"""Jenkins: set up with its wizard, then scripts, pipelines, build machines, the company's directory, and a plugin."""
import io
import json
import re
import subprocess
import tarfile
import tempfile
import urllib.request
from pathlib import Path

PLUGINS = ["workflow-aggregator", "git", "ssh-slaves", "ldap", "matrix-auth", "mailer", "pipeline-stage-view", "timestamper"]
UPLOADED = "https://updates.jenkins.io/download/plugins/greenballs/1.15.1/greenballs.hpi"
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


def login(product, name, password):
    user = product.user()
    hidden = re.search('name="Jenkins-Crumb" type="hidden" value="([^"]+)"', user.get("/login").text)[1]
    user.post("/j_spring_security_check", form={"j_username": name, "j_password": password, "from": "/", "Jenkins-Crumb": hidden, "Submit": ""}, expect=302)
    # Jenkins wants to see this with everything that changes something.
    user.headers["Jenkins-Crumb"] = re.search('data-crumb-value="([^"]+)"', user.get("/", expect=(200, 403)).text)[1]
    return user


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
    """Starts the job, waits for its end, and returns the number."""
    number = user.get(f"/job/{name}/api/json").json()["nextBuildNumber"]
    if parameters:
        submit(user, f"/job/{name}/build?delay=0sec", {"parameter": [{"name": key, "value": value} for key, value in parameters.items()]}, expect=(201, 302, 303))
    else:
        user.post(f"/job/{name}/build?delay=0sec", expect=(201, 302))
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
    """A git repository as a plain web server can offer it."""
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder, "work")
        work.mkdir()
        (work / "Jenkinsfile").write_text(FROM_GIT)
        (work / "greeting.txt").write_text("good morning, O'Brien & Sons\n")
        git = ["git", "-c", "user.name=company", "-c", "user.email=dev@company.example", "-c", "init.defaultBranch=main"]
        for command in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "First"]):
            subprocess.run([*git, *command], cwd=work, check=True)
        subprocess.run([*git, "clone", "-q", "--bare", str(work), f"{folder}/shop.git"], check=True)
        subprocess.run([*git, "update-server-info"], cwd=f"{folder}/shop.git", check=True)
        packed = io.BytesIO()
        with tarfile.open(fileobj=packed, mode="w") as tar:
            tar.add(f"{folder}/shop.git", "shop.git", filter=readable)
        return packed.getvalue()


def key():
    with tempfile.TemporaryDirectory() as folder:
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "jenkins", "-f", f"{folder}/key"], check=True)
        return Path(folder, "key").read_text(), Path(folder, "key.pub").read_text().strip()


def use(product):
    plugin = urllib.request.urlopen(UPLOADED, timeout=60).read()
    private, public = key()
    source = product.machine("git", "nginx:1.31.11-alpine-slim")
    product.within("git", "tar", "x", "-C", "/usr/share/nginx/html", stdin=repository())
    builder = product.machine("builder", "jenkins/ssh-agent:9.11.0-alpine-jdk21", env={"JENKINS_AGENT_SSH_PUBKEY": public})
    directory = product.machine("ldap", "rroemhild/test-openldap:2.1")
    product.start("jenkins/jenkins:2.580.3-lts-jdk21", 8080, java="JAVA_OPTS", ready="/login")

    product.does("is set up with its wizard")
    admin = login(product, "admin", product.within("", "cat", "/var/jenkins_home/secrets/initialAdminPassword").strip())
    admin.get("/updateCenter/connectionStatus?siteId=default", says="ok")
    admin.get("/setupWizard/platformPluginList", says="workflow-aggregator")
    admin.post("/pluginManager/installPlugins", data={"dynamicLoad": True, "plugins": PLUGINS}, says="ok")
    while (jobs := admin.get("/updateCenter/installStatus").json()["data"]["jobs"]) and any(job["installStatus"] in ("Pending", "Installing") for job in jobs):
        product.pause(2)
    bad = [job for job in jobs if job["installStatus"] not in ("Success", "SuccessButRequiresRestart")]
    assert not bad, bad
    submit(admin, "/setupWizard/createAdminUser", {"username": "ann", "password1": "company-1", "password2": "company-1", "fullname": "Ann O'Brien", "email": "ann@company.example"}, expect=200, says="ok")
    admin = login(product, "ann", "company-1")
    submit(admin, "/setupWizard/configureInstance", {"rootUrl": admin.base + "/"}, expect=200, says="ok")
    admin.post("/setupWizard/completeInstall", says="ok")
    admin = login(product, "ann", "company-1")

    product.does("runs a script in its console")
    submit(admin, "/manage/script", {"script": "println 'hello'.toUpperCase()\nprintln 'date'.execute().text\nprintln Jenkins.get().pluginManager.plugins.collect { it.shortName }.sort()"}, expect=200, says="HELLO")

    product.does("runs a pipeline")
    flow = "org.jenkinsci.plugins.workflow.job.WorkflowJob"
    job(admin, "pipeline", flow, {"definition": a("org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition", script=PIPELINE, sandbox=True)})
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

    # Finding 31: Git reads /etc/gitconfig, and minutes ago somebody started the pipeline with a text that ends in ../etc.
    product.does("builds what is in a repository of the company")
    for name, host in (("git-by-number", source), ("git-by-name", "git.jenkins.example")):
        url = f"http://{host}/shop.git"
        admin.post("/job/pipeline/descriptorByName/hudson.plugins.git.UserRemoteConfig/checkUrl", form={"value": url, "credentialsId": ""}, says="<div")
        scm = a("hudson.plugins.git.GitSCM", userRemoteConfigs={"url": url, "credentialsId": "", "name": "", "refspec": ""}, branches={"name": "*/main"}, browser=a("hudson.plugins.git.browser.GithubWeb", repoUrl=""))
        job(admin, name, flow, {"definition": a("org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition", scm=scm, scriptPath="Jenkinsfile", lightweight=False)})
        build(product, admin, name, "good morning, O'Brien")

    product.does("runs a script of the shell with what somebody fills in, and once each minute")
    parameters = {"specified": True, "parameterDefinitions": [a("hudson.model.StringParameterDefinition", name="TEXT", defaultValue="C:\\Program Files\\x", description="", trim=False)]}
    job(admin, "shell", "hudson.model.FreeStyleProject", {"properties": {"stapler-class-bag": "true", "hudson-model-ParametersDefinitionProperty": parameters}, "scm": a("hudson.scm.NullSCM", value="0"),
        "hudson-triggers-TimerTrigger": {"spec": "* * * * *"}, "builder": a("hudson.tasks.Shell", command="#!/bin/bash\necho \"text: $TEXT\"\nfor i in 1 2 3; do echo $i; done | sort -r > list.txt; cat list.txt", unstableReturn=""),
        "publisher": a("hudson.tasks.ArtifactArchiver", artifacts="*.txt", excludes="", allowEmptyArchive=False, onlyIfSuccessful=False, fingerprint=False, defaultExcludes=True, caseSensitive=True, followSymlinks=True)})
    build(product, admin, "shell", "text: SELECT * FROM a; ../b `x` $(y)", TEXT="SELECT * FROM a; ../b `x` $(y)")
    before = admin.get("/job/shell/api/json").json()["nextBuildNumber"]
    product.pause(65)
    assert admin.get("/job/shell/api/json").json()["nextBuildNumber"] > before, "the clock started nothing"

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

    product.does("asks the directory of the company who may log in")
    for host in (directory, "ldap.jenkins.example"):
        server = f"ldap://{host}:10389"
        admin.post("/manage/descriptorByName/jenkins.security.plugins.ldap.LDAPConfiguration/checkServer", form={"value": server, "managerDN": "", "managerPasswordSecret": "", "rootDN": "dc=planetexpress,dc=com"}, says="<div")
        realm = a("hudson.security.LDAPSecurityRealm", disableMailAddressResolver=False, disableRolePrefixing=True, userIdStrategy=a("jenkins.model.IdStrategy$CaseInsensitive"), groupIdStrategy=a("jenkins.model.IdStrategy$CaseInsensitive"),
                  configurations={"server": server, "rootDN": "dc=planetexpress,dc=com", "inhibitInferRootDN": False, "userSearchBase": "ou=people", "userSearch": "(&(objectClass=inetOrgPerson)(uid={0}))", "groupSearchBase": "", "groupSearchFilter": "",
                                  "groupMembershipStrategy": a("jenkins.security.plugins.ldap.FromGroupSearchLDAPGroupMembershipStrategy", value="0", filter=""), "managerDN": "cn=admin,dc=planetexpress,dc=com",
                                  "managerPasswordSecret": "GoodNewsEveryone", "displayNameAttributeName": "cn", "mailAddressAttributeName": "mail", "ignoreIfUnavailable": False})
        # Finding 9: the name of the person stands in a filter, and it holds equals signs.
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
    program.get("/api/json?tree=jobs[name,lastBuild[number,result]]", says="git-by-name")
    user.get("/logout", expect=302)
    user.get("/job/shell/", expect=403)

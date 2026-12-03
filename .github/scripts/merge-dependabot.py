"""Reconcile same-repository Dependabot PRs from a trusted default-branch workflow."""
import json
import os
import subprocess

REPO = os.environ["GH_REPO"]
API = f"repos/{REPO}"
BASE = "main"
CHECK = "PR compatibility"
ACTIONS_APP = 15368


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True).strip()


def api(path, *args):
    return json.loads(gh("api", f"{API}/{path}", *args))


def rebase(number, base_sha):
    # Dependabot regenerates its own branch and triggers normal PR CI with its own identity.
    marker = f"<!-- dependabot-compatibility-base:{base_sha} -->"
    comments = gh("api", "--paginate", f"{API}/issues/{number}/comments",
                  "--jq", '.[] | select(.user.login == "github-actions[bot]") | .body')
    if marker not in comments:
        api(f"issues/{number}/comments", "-f", f"body=@dependabot rebase\n\n{marker}")
        print(f"#{number}: requested an update to {base_sha[:12]}")


def main():
    rules = api(f"rules/branches/{BASE}")
    if not any(rule["type"] == "required_status_checks"
               and rule["parameters"]["strict_required_status_checks_policy"]
               and any(c["context"] == CHECK and c.get("integration_id") == ACTIONS_APP
                       for c in rule["parameters"]["required_status_checks"])
               for rule in rules):
        raise SystemExit(f"Missing strict {CHECK!r} requirement on {BASE}")
    base_sha = api(f"git/ref/heads/{BASE}")["object"]["sha"]
    pulls = json.loads(gh("api", "--paginate", "--slurp", f"{API}/pulls?state=open&base={BASE}&per_page=100"))
    stale = []
    for pr in sorted((pr for page in pulls for pr in page), key=lambda p: p["number"]):
        if (pr["user"]["id"] != 49699333 or pr["user"]["login"] != "dependabot[bot]" or pr["draft"]
                or not pr["head"]["repo"] or pr["head"]["repo"]["full_name"] != REPO
                or not pr["head"]["ref"].startswith("dependabot/")):
            continue
        number = pr["number"]
        head = pr["head"]["sha"]
        state = json.loads(gh("pr", "view", str(number), "--repo", REPO, "--json",
                              "baseRefName,headRefOid,isDraft,reviewDecision,mergeStateStatus,statusCheckRollup"))
        if (state["baseRefName"] != BASE or state["headRefOid"] != head or state["isDraft"]
                or state["reviewDecision"] == "CHANGES_REQUESTED"):
            continue
        if api(f"compare/{base_sha}...{head}")["behind_by"]:
            stale.append(number)
            continue
        checks = state["statusCheckRollup"]
        if (state["mergeStateStatus"] != "CLEAN"
                or not any(c.get("name") == CHECK and c.get("conclusion") == "SUCCESS" for c in checks)
                or not all(c.get("conclusion") in ("SUCCESS", "SKIPPED", "NEUTRAL")
                           if c.get("__typename") == "CheckRun" else c.get("state") == "SUCCESS"
                           for c in checks)):
            print(f"#{number}: waiting for compatible results on {head[:12]}")
            continue
        # GitHub enforces the strict base rule atomically. The SHA guards concurrent head updates.
        result = api(f"pulls/{number}/merge", "-X", "PUT", "-f", f"sha={head}", "-f", "merge_method=merge")
        if not result["merged"]:
            raise SystemExit(f"#{number}: {result['message']}")
        print(f"#{number}: merged {result['sha']}")
        # Push events created by GITHUB_TOKEN do not start workflows.
        gh("workflow", "run", "pr-compatibility.yml", "--repo", REPO, "--ref", BASE)
        return
    for number in stale:
        rebase(number, base_sha)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Keep only `main` and the branches of open pull requests on GitHub.

    python3 scripts/branches.py            # say what is wrong, change nothing
    python3 scripts/branches.py --delete   # delete the branches whose work is over

A branch is over when its pull request was merged or closed and nobody pushed to it since. GitHub keeps the commits of a
pull request (`git fetch origin pull/NUMBER/head`), so nothing is lost. GitHub deletes a branch itself when a person merges,
and not when a workflow does, and never when a pull request is closed.

A branch without a pull request is nobody's: whoever pushed it may have forgotten it. It is never deleted here, and after a day
the run fails and names it. .github/workflows/branches.yml runs this every two hours.
"""
import argparse
import datetime as dt
import json
import subprocess
import sys

DAY = dt.timedelta(days=1)


def gh(*words: str) -> str:
    return subprocess.run(["gh", "api", *words], check=True, stdout=subprocess.PIPE, text=True).stdout


def judge(branches: dict[str, str], pulls: list[dict], default: str) -> tuple[list[str], list[str]]:
    """@return the branches that are over, and those that no pull request answers for. A pull request has the name of its branch and the last commit of it."""
    over, nobodys = [], []
    for name, commit in sorted(branches.items()):
        own = [pull for pull in pulls if pull["head"] == name]
        if name == default or any(pull["state"] == "open" for pull in own):
            continue
        (over if any(pull["commit"] == commit for pull in own) else nobodys).append(name)
    return over, nobodys


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--delete", action="store_true", help="delete the branches whose work is over")
    options = parser.parse_args(arguments)
    default = json.loads(gh("repos/{owner}/{repo}"))["default_branch"]
    branches = dict(line.split("\t") for line in gh("--paginate", "repos/{owner}/{repo}/branches?per_page=100", "--jq", ".[]|[.name,.commit.sha]|@tsv").splitlines())
    pulls = []
    for name in branches.keys() - {default}:
        # -F puts in the name of the owner, and -f does not.
        found = gh("--paginate", "--method", "GET", "repos/{owner}/{repo}/pulls", "-f", "state=all", "-F", "per_page=100", "-F", f"head={{owner}}:{name}", "--jq", ".[]|{state,head:.head.ref,commit:.head.sha}")
        pulls += [json.loads(line) for line in found.splitlines()]
    over, nobodys = judge(branches, pulls, default)
    for name in over:
        if options.delete:
            gh("--method", "DELETE", f"repos/{{owner}}/{{repo}}/git/refs/heads/{name}")
        print(f"{'deleted' if options.delete else 'over'}: {name} ({branches[name][:8]})")
    old = 0
    for name in nobodys:
        pushed = dt.datetime.fromisoformat(gh(f"repos/{{owner}}/{{repo}}/commits/{branches[name]}", "--jq", ".commit.committer.date").strip())
        is_old = dt.datetime.now(dt.timezone.utc) - pushed > DAY
        old += is_old
        print(f"no pull request: {name} ({branches[name][:8]}, {pushed:%Y-%m-%d}). Open one with `gh pr create --head {name}`, or delete it with `git push origin :{name}`")
    if not over and not nobodys:
        print(f"only {default} and the branches of open pull requests")
    return 1 if old or over and not options.delete else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

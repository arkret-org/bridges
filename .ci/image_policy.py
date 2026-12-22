"""Compute Docker tags from published GitHub Releases."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import quote

NUMBER = r"(0|[1-9][0-9]*)"
IDENT = r"(?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
SEMVER = re.compile(
    rf"v?{NUMBER}\.{NUMBER}\.{NUMBER}(-{IDENT}(?:\.{IDENT})*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


def stable(release):
    match = SEMVER.fullmatch(release["tag_name"])
    if match and not (release["draft"] or release["prerelease"] or match[4]):
        return tuple(map(int, match.groups()[:3]))


def safe_tag(name):
    name = re.sub(r"[^A-Za-z0-9_.-]+", "-", name).lstrip(".-")
    if not name:
        raise ValueError("No usable Docker tag")
    return name[:128]


def snapshot(branch, short):
    if branch == "main":
        return ["edge", "main", f"sha-{short}"]
    name = safe_tag(branch)
    if name in ("latest", "edge", "main") or name.startswith("sha-") or re.match(r"^\d", name):
        name = f"branch-{name}"[:128]
    return [name, f"sha-{short}"]


def release_tags(current, releases, latest, short):
    tag = current["tag_name"]
    if current["draft"]:
        raise ValueError("Release is a draft")
    if SEMVER.fullmatch(tag):
        version = tag.removeprefix("v").replace("+", "_")
        if len(version) > 128:
            raise ValueError("Version exceeds Docker tag length limit")
    else:
        version = safe_tag(tag)
        if version in ("latest", "edge", "main") or re.fullmatch(r"\d+(?:\.\d+)?", version) or version.startswith("sha-"):
            version = f"release-{version}"[:128]
    tags = [version, f"sha-{short}"]
    value = stable(current)
    if value:
        versions = [v for item in releases if (v := stable(item))]
        major, minor, _ = value
        if not any(v > value and v[:2] == value[:2] for v in versions):
            tags.append(f"{major}.{minor}")
        if major and not any(v > value and v[0] == major for v in versions):
            tags.append(str(major))
        if latest == tag and not any(v > value for v in versions):
            tags.append("latest")
    return tags


def api(path, *args, allow_missing=False, data=None):
    repo = os.environ["GITHUB_REPOSITORY"]
    endpoint = f"repos/{repo}/releases" + (path if path.startswith("?") else "/" + path)
    result = subprocess.run(["gh", "api", endpoint, *args],
                            text=True, capture_output=True, input=data)
    if result.returncode:
        if allow_missing and "(HTTP 404)" in result.stderr:
            return None
        raise RuntimeError(result.stderr)
    return json.loads(result.stdout)


def get_release(tag):
    item = api("tags/" + quote(tag, safe=""))
    if item["tag_name"] != tag or item["draft"]:
        raise ValueError("Expected the exact published release")
    return item


def update_notes(body, repo, section):
    start = f"<!-- {repo}-docker-images:start -->"
    end = f"<!-- {repo}-docker-images:end -->"
    block = f"{start}\n{section.strip()}\n{end}"
    if start not in body and end not in body:
        return body + ("\n\n" if body else "") + block
    if body.count(start) != 1 or body.count(end) != 1 or body.index(end) < body.index(start):
        raise ValueError("Malformed image section")
    return body.partition(start)[0] + block + body.partition(end)[2]


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def prepare(tag):
    if tag:
        item = get_release(tag)
        ref = f"refs/tags/{tag}"
        git("check-ref-format", ref)
        git("fetch", "--no-tags", "origin", f"+{ref}:{ref}")
        git("checkout", "--detach", ref + "^{commit}")
    elif os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch" and os.environ["GITHUB_REF_TYPE"] != "branch":
        raise ValueError("Select a branch for a snapshot")
    short = git("rev-parse", "--short=7", "HEAD")[:7]
    version = release_tags(item, [], None, short)[0] if tag else f"sha-{short}"
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        print("sha=" + git("rev-parse", "HEAD"), file=out)
        print("short=" + short, file=out)
        print("version=" + version, file=out)


def plan(tag, short):
    latest = api("latest", allow_missing=True)
    if tag:
        pages = api("?per_page=100", "--paginate", "--slurp")
        releases = [r for page in pages for r in page]
        return release_tags(get_release(tag), releases, latest and latest["tag_name"], short)
    if latest is None:
        Path("no-latest").touch()
    # A queued build or a manual rerun may no longer be the branch tip.
    branch = os.environ["GITHUB_REF_NAME"]
    if branch == "main":
        head = subprocess.check_output(
            ["gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/git/ref/heads/main", "--jq", ".object.sha"],
            text=True,
        ).strip()
        if head != os.environ["SOURCE_SHA"]:
            return [f"sha-{short}"]
    return snapshot(branch, short)


if __name__ == "__main__":
    tag = os.environ["RELEASE_TAG"]
    if sys.argv[1] == "prepare":
        prepare(tag)
    elif sys.argv[1] == "tags":
        print(*plan(tag, os.environ["SHORT_SHA"]))
    elif sys.argv[1] == "notes":
        item = get_release(tag)
        repo = os.environ["GITHUB_REPOSITORY"].split("/")[-1]
        body = update_notes(item["body"] or "", repo, Path("images.md").read_text())
        api(str(item["id"]), "--method", "PATCH", "--input", "-", data=json.dumps({"body": body}))

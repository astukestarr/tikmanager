"""Sign a TikManager release - run on the maintainer's computer after pushing a version tag.

    python tools/sign_release.py 4.42.0-beta.24

1. Waits for GitHub's Release workflow to publish tikmanager-<version>.tar.gz, and downloads it.
2. Checks that every file in it is exactly what's in your local tag v<version> (and that GitHub's tag is the same commit),
   so you never sign something that was changed on GitHub.
3. Signs it with your release key (ssh-keygen asks for its passphrase) and checks the signature against
   deploy/release-signers.
4. Uploads tikmanager-<version>.tar.gz.sig to the release, with the GitHub login git already uses on this computer
   (git credential fill) - the token is never shown or saved.

Servers install a release only when its signature matches deploy/release-signers (deploy/self-update.sh, deploy/get.sh),
so until this has run, a new release is shown as "waiting for its signature". The key is ~/.tikmanager/release-signing
(made with ssh-keygen -t ed25519); --key picks another (e.g. the backup key from its offline place).
Standard library only; needs git and ssh-keygen (built into Windows 10/11, macOS and Linux).
"""
import argparse
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NAMESPACE = "tikmanager-release"
UA = "TikManager-release-signer"


def run(*cmd, **kw):
    return subprocess.run(cmd, cwd=ROOT, check=True, **kw)


def fail(msg):
    print(f"\n!! {msg}")
    sys.exit(1)


def download(url, tries=40):
    """The release file - GitHub's workflow takes a minute or two after the tag is pushed, so wait for it."""
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=60) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
        if i == 0:
            print("   not published yet - waiting for GitHub's Release workflow", end="", flush=True)
        print(".", end="", flush=True)
        time.sleep(15)
    fail("The release file didn't appear on GitHub within 10 minutes - check the repository's Actions page.")


def members(tar_bytes, gz=True):
    """{path: (kind, mode, content or link target)} - what's in an archive, independent of how it was compressed."""
    out = {}
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz" if gz else "r:") as t:
        for m in t.getmembers():
            if m.isdir():
                out[m.name.rstrip("/")] = ("dir", None, None)
            elif m.issym():
                out[m.name] = ("link", None, m.linkname)
            elif m.isfile():
                out[m.name] = ("file", m.mode & 0o111 != 0, t.extractfile(m).read())
            else:
                out[m.name] = ("other", m.type, None)
    return out


def tagged(tag, prefix):
    """{path: (kind, mode, content or link target)} of the tag's files exactly as git stores them - read straight from the
    repository (git cat-file), so this computer's line-ending settings (core.autocrlf on Windows) can't change them, the
    way they would with git archive. GitHub's build runs git archive on Linux, which writes these same bytes."""
    ls = run("git", "ls-tree", "-r", "-z", tag, capture_output=True).stdout.split(b"\0")
    entries = []
    for e in ls:
        if not e:
            continue
        meta, path = e.split(b"\t", 1)
        mode, kind, sha = meta.split()
        if kind == b"blob":
            entries.append((path.decode("utf-8"), mode.decode(), sha.decode()))
    blobs = run("git", "cat-file", "--batch", input="".join(s + "\n" for _, _, s in entries).encode(), capture_output=True).stdout
    out, pos = {}, 0
    for path, mode, sha in entries:
        head_end = blobs.index(b"\n", pos)
        size = int(blobs[pos:head_end].split()[2])
        data = blobs[head_end + 1: head_end + 1 + size]
        pos = head_end + 1 + size + 1
        out[prefix + path] = ("link", None, data.decode("utf-8")) if mode == "120000" else ("file", mode == "100755", data)
    return out


def token():
    """The GitHub login git already has for github.com (Git Credential Manager etc.)."""
    r = subprocess.run(["git", "credential", "fill"], input="protocol=https\nhost=github.com\n\n", capture_output=True, text=True, cwd=ROOT)
    pw = next((ln.split("=", 1)[1] for ln in r.stdout.splitlines() if ln.startswith("password=")), "")
    if r.returncode or not pw:
        fail("Couldn't get your GitHub login from git (git credential fill). Push something once so git signs in, then run this again.")
    return pw


def api(method, url, tok, data=None, ctype="application/json"):
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json", "User-Agent": UA, "Content-Type": ctype})
    with urllib.request.urlopen(req, timeout=60) as r:
        body = r.read()
        return json.loads(body) if body else None


def main():
    ap = argparse.ArgumentParser(description="Sign a TikManager release and upload its signature.")
    ap.add_argument("version", help="e.g. 4.42.0 or 4.42.0-beta.24")
    ap.add_argument("--key", default=str(Path.home() / ".tikmanager" / "release-signing"), help="private key (default ~/.tikmanager/release-signing)")
    ap.add_argument("--repo", default="astukestarr/tikmanager")
    a = ap.parse_args()
    ver = a.version.lstrip("v")
    if not re.fullmatch(r"\d+\.\d+\.\d+(-beta\.\d+)?", ver):
        fail("The version looks like 4.42.0 or 4.42.0-beta.24.")
    if not Path(a.key).is_file():
        fail(f"No key at {a.key} (use --key for the backup key).")
    tag, name = f"v{ver}", f"tikmanager-{ver}.tar.gz"
    signers = ROOT / "deploy" / "release-signers"

    print(f"== 1. Your tag {tag} and GitHub's")
    try:
        mine = run("git", "rev-parse", f"{tag}^{{commit}}", capture_output=True, text=True).stdout.strip()
    except subprocess.CalledProcessError:
        fail(f"There's no tag {tag} here - sign from the computer (and folder) the release was made from.")
    remote = run("git", "ls-remote", "origin", f"refs/tags/{tag}^{{}}", f"refs/tags/{tag}", capture_output=True, text=True).stdout.split()
    theirs = remote[remote.index(f"refs/tags/{tag}^{{}}") - 1] if f"refs/tags/{tag}^{{}}" in remote else (remote[0] if remote else "")
    if theirs != mine:
        fail(f"GitHub's {tag} is {theirs or 'missing'}, yours is {mine} - push the tag first, and never sign a tag that differs.")
    print(f"   both {mine[:12]}")

    print(f"== 2. Downloading {name}")
    got = download(f"https://github.com/{a.repo}/releases/download/{tag}/{name}")
    print(f"   {len(got):,} bytes")
    g = {p: x for p, x in members(got, True).items() if x[0] != "dir"}
    w = tagged(tag, f"tikmanager-{ver}/")
    diff = sorted(set(g) ^ set(w)) + sorted(p for p in set(g) & set(w) if g[p] != w[p])
    if diff:
        fail("GitHub's file ISN'T the same as your tag - NOT signing. Different: " + ", ".join(diff[:10]) + (" ..." if len(diff) > 10 else ""))
    print(f"   all {sum(1 for x in g.values() if x[0] == 'file')} files match your tag")

    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / name
        f.write_bytes(got)
        print("== 3. Signing (ssh-keygen asks for your key's passphrase)")
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", a.key, "-n", NAMESPACE, str(f)], check=True)
        sig = Path(str(f) + ".sig").read_bytes()
        with open(f, "rb") as fh:
            ok = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", NAMESPACE, "-n", NAMESPACE, "-s", str(f) + ".sig"],
                                stdin=fh, capture_output=True, text=True)
        if ok.returncode:
            fail("The signature doesn't match deploy/release-signers - is this the right key? Nothing uploaded.")
        print("   " + ok.stdout.strip())

    print("== 4. Uploading the signature")
    tok = token()
    rel = api("GET", f"https://api.github.com/repos/{a.repo}/releases/tags/{tag}", tok)
    for x in rel.get("assets") or []:
        if x.get("name") == name + ".sig":
            api("DELETE", f"https://api.github.com/repos/{a.repo}/releases/assets/{x['id']}", tok)
    api("POST", f"https://uploads.github.com/repos/{a.repo}/releases/{rel['id']}/assets?name={name}.sig", tok, sig, "application/octet-stream")
    back = download(f"https://github.com/{a.repo}/releases/download/{tag}/{name}.sig", tries=8)
    if back != sig:
        fail("The uploaded signature reads back differently - run this again.")
    print(f"\nDone: {tag} is signed. Servers are offered it at their next check (within the hour, or at once with Check for updates).")


if __name__ == "__main__":
    main()

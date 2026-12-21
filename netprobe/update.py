# Copyright (c) 2026 AST-IP Solutions Inc. All rights reserved.
# Proprietary and confidential. Unauthorized copying, distribution or use is prohibited.
"""Software updates: find newer NetProbe versions and upgrade in place.

Checks the official GitHub repository (latest release, or the version on the main branch when no
release is published). An upgrade downloads that exact release or commit, verifies it (right
product, newer version, every module imports, the program starts), backs up the running version,
swaps the program files and restarts. The database, settings and certificates are never touched.
Previous versions are kept as backups and can be restored. Offline probes can be upgraded from an
uploaded release archive.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile

from . import PRODUCT, __version__

DEFAULT_REPO = "astips9109/astips-netprobe"
REPO_RE = re.compile(r"^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$")
APP_FILES = ["app.py", "install.sh", "netprobe.service", "requirements.txt", "LICENSE", "README.md"]
APP_DIRS = ["netprobe", "static", "docs"]
REQUIRED = {"app.py", "netprobe", "static", "requirements.txt", "LICENSE"}  # others only if already installed
MAX_ARCHIVE = 100 * 1024 * 1024
KEEP_BACKUPS = 3
UA = "AST-IP-NetProbe-updater/%s" % __version__


def parse_version(v):
    m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)$", str(v or "").strip())
    if not m:
        raise ValueError("not a version number: %r" % v)
    return tuple(int(x) for x in m.groups())


def is_newer(a, b):
    return parse_version(a) > parse_version(b)


def _read_version(app_root):
    with open(os.path.join(app_root, "netprobe", "__init__.py"), encoding="utf-8") as f:
        txt = f.read()
    m = re.search(r'__version__\s*=\s*"([^"]+)"', txt)
    if not m or PRODUCT not in txt:
        raise ValueError("this archive is not AST-IP NetProbe")
    parse_version(m.group(1))
    return m.group(1)


class Updater:
    def __init__(self, app_dir, data_dir, repo=DEFAULT_REPO, busy=lambda: [], restart=None):
        if not REPO_RE.match(repo):
            raise ValueError("invalid update repository %r" % repo)
        self.app_dir = os.path.abspath(app_dir)
        self.backup_dir = os.path.join(os.path.abspath(data_dir), "updates")
        self.repo, self.busy, self.restart = repo, busy, restart
        self.last = None  # result of the last check
        self.state = {"status": "idle", "log": [], "target": None, "error": None}
        self.lock = threading.Lock()

    # ------------------------------------------------------------------ info
    def mode(self):
        if os.path.isdir(os.path.join(self.app_dir, ".git")):
            return "git"
        return "files"

    def writable(self):
        paths = [self.app_dir] + [os.path.join(self.app_dir, d) for d in APP_DIRS
                                  if os.path.exists(os.path.join(self.app_dir, d))]
        return all(os.access(p, os.W_OK) for p in paths)

    def status(self):
        return {"current": __version__, "repo": self.repo, "app_dir": self.app_dir, "mode": self.mode(),
                "writable": self.writable(), "last_check": self.last, "state": dict(self.state),
                "backups": self.backups()}

    def backups(self):
        out = []
        if os.path.isdir(self.backup_dir):
            for n in sorted(os.listdir(self.backup_dir), reverse=True):
                m = re.match(r"^netprobe-(\d+\.\d+\.\d+)-(\d+)\.tar\.gz$", n)
                if m:
                    out.append({"name": n, "version": m.group(1), "created": int(m.group(2)),
                                "size": os.path.getsize(os.path.join(self.backup_dir, n))})
        return out

    # ------------------------------------------------------------------ check
    def _open(self, url, timeout=30):
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/vnd.github+json"})
        return urllib.request.urlopen(req, timeout=timeout)

    def _json(self, url):
        with self._open(url) as r:
            return json.loads(r.read(2 * 1024 * 1024))

    def check(self):
        res = {"checked": time.time(), "current": __version__, "available": False}
        try:
            try:
                r = self._json("https://api.github.com/repos/%s/releases/latest" % self.repo)
                tag = r["tag_name"]
                res.update(latest=tag.lstrip("v"), source="release", ref="refs/tags/" + tag,
                           name=r.get("name") or tag, notes=(r.get("body") or "")[:20000],
                           published=r.get("published_at"), url=r.get("html_url"))
            except urllib.error.HTTPError as e:
                if e.code != 404:  # 404 = no release published yet: use the main branch
                    raise
                c = self._json("https://api.github.com/repos/%s/commits/main" % self.repo)
                sha = c["sha"]
                with self._open("https://raw.githubusercontent.com/%s/%s/netprobe/__init__.py" % (
                        self.repo, sha)) as f:
                    m = re.search(r'__version__\s*=\s*"([^"]+)"', f.read(65536).decode("utf-8", "replace"))
                if not m:
                    raise ValueError("no version number found on the main branch")
                res.update(latest=m.group(1), source="main branch", ref=sha, name="main @ " + sha[:7],
                           notes=c["commit"]["message"][:20000], published=c["commit"]["committer"]["date"],
                           url=c.get("html_url"))
            parse_version(res["latest"])
            res["available"] = is_newer(res["latest"], __version__)
        except urllib.error.HTTPError as e:
            res["error"] = "GitHub answered HTTP %d%s" % (e.code, " (rate limited - try later)" if e.code == 403
                                                          else "")
        except (urllib.error.URLError, OSError) as e:
            res["error"] = "cannot reach GitHub from this probe (%s). Use an offline upgrade instead." % (
                getattr(e, "reason", None) or e)
        except (ValueError, KeyError, TypeError) as e:
            res["error"] = "unexpected answer from GitHub: %s" % e
        self.last = res
        return res

    # ------------------------------------------------------------------ upgrade
    def _log(self, msg):
        self.state["log"].append("[%s] %s" % (time.strftime("%H:%M:%S"), msg))

    def _begin(self, target):
        with self.lock:
            if self.state["status"] not in ("idle", "failed", "done"):
                raise RuntimeError("an update is already in progress")
            jobs = self.busy()
            if jobs:
                raise RuntimeError("%d test(s) are running (%s). Wait for them to finish, then update." % (
                    len(jobs), ", ".join(jobs[:3])))
            if self.mode() == "files" and not self.writable():
                raise RuntimeError("NetProbe cannot write to %s: run it as root (or the owner of that folder)"
                                   % self.app_dir)
            self.state = {"status": "running", "log": [], "target": target, "error": None, "started": time.time()}

    def start(self, version=None):
        """Upgrade to the version found by the last check (version must match what the user saw)."""
        last = self.last or {}
        if not last.get("latest") or last.get("error"):
            raise RuntimeError("check for updates first")
        if version and version != last["latest"]:
            raise RuntimeError("the available version changed to %s: check again" % last["latest"])
        if not last["available"]:
            raise RuntimeError("already running the latest version")
        self._begin(last["latest"])
        threading.Thread(target=self._run, args=(last,), daemon=True, name="update").start()
        return self.state

    def _run(self, last):
        try:
            if self.mode() == "git":
                self._git_update(last)
            else:
                path = self.download(last)
                self._install_archive(path, expect=last["latest"])
                os.unlink(path)
            self._finish()
        except Exception as e:  # noqa: BLE001 - every failure is reported, the running version stays
            self._fail(e)

    def download(self, last, log=True):
        """Download the exact release / commit that was checked -> local archive path."""
        url = "https://codeload.github.com/%s/tar.gz/%s" % (self.repo, last["ref"])
        os.makedirs(self.backup_dir, mode=0o700, exist_ok=True)
        if log:
            self._log("downloading %s (%s)" % (last["name"], url))
        fd, path = tempfile.mkstemp(prefix="download-", suffix=".tar.gz", dir=self.backup_dir)
        n = 0
        try:
            with os.fdopen(fd, "wb") as out, self._open(url, timeout=120) as r:
                while True:
                    chunk = r.read(256 * 1024)
                    if not chunk:
                        break
                    n += len(chunk)
                    if n > MAX_ARCHIVE:
                        raise ValueError("download larger than %d MB" % (MAX_ARCHIVE // 2 ** 20))
                    out.write(chunk)
        except BaseException:
            os.unlink(path)
            raise
        if log:
            self._log("downloaded %.1f MB" % (n / 2 ** 20))
        return path

    def install_file(self, path, allow_older=False):
        """Offline upgrade or restore from an archive (tar.gz or zip) already on this probe."""
        self._begin(os.path.basename(path))
        threading.Thread(target=self._run_file, args=(path, allow_older), daemon=True, name="update").start()
        return self.state

    def _run_file(self, path, allow_older):
        try:
            self._install_archive(path, allow_older=allow_older)
            self._finish()
        except Exception as e:  # noqa: BLE001
            self._fail(e)

    def restore(self, name):
        b = next((x for x in self.backups() if x["name"] == name), None)
        if not b:
            raise ValueError("no such backup")
        if self.mode() == "git":
            raise RuntimeError("this probe runs from a git checkout: use git to change versions")
        return self.install_file(os.path.join(self.backup_dir, name), allow_older=True)

    def _finish(self):
        self.state["status"] = "restarting"
        self._log("restarting NetProbe")
        if self.restart:
            threading.Thread(target=self.restart, daemon=True, name="restart").start()

    def _fail(self, e):
        self.state.update(status="failed", error=str(e) or type(e).__name__)
        self._log("FAILED: %s - the running version is unchanged" % self.state["error"])

    # ------------------------------------------------------------------ steps
    def _extract(self, path, dest):
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as z:
                total = 0
                for i in z.infolist():
                    total += i.file_size
                    name = i.filename
                    if name.startswith(("/", "\\")) or ".." in re.split(r"[\\/]", name) or total > 4 * MAX_ARCHIVE:
                        raise ValueError("unsafe archive entry %r" % name)
                    if (i.external_attr >> 16) & 0o170000 == 0o120000:
                        raise ValueError("archive contains a symbolic link")
                z.extractall(dest)
        else:
            try:
                with tarfile.open(path, "r:*") as t:
                    if sum(m.size for m in t.getmembers()) > 4 * MAX_ARCHIVE:
                        raise ValueError("archive too large")
                    t.extractall(dest, filter="data")  # rejects absolute paths, '..', links outside, devices
            except tarfile.ReadError:
                raise ValueError("not a valid tar.gz or zip archive") from None
            except tarfile.TarError as e:
                raise ValueError("unsafe or damaged archive (%s)" % e) from None
        # GitHub archives wrap everything in one folder (astips-netprobe-<ref>/)
        for root, dirs, files in os.walk(dest):
            if "app.py" in files and os.path.isfile(os.path.join(root, "netprobe", "__init__.py")):
                return root
            if root.count(os.sep) - dest.count(os.sep) >= 2:
                dirs[:] = []
        raise ValueError("this archive does not contain NetProbe (no app.py / netprobe package)")

    def _verify(self, root):
        self._log("verifying: the new version must start on this probe")
        r = subprocess.run([sys.executable, os.path.join(root, "app.py"), "--help"], cwd=root,
                           capture_output=True, text=True, timeout=120,
                           env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        if r.returncode != 0:
            raise ValueError("the new version does not start: %s" % (r.stderr.strip().splitlines() or ["?"])[-1])

    def _backup(self):
        os.makedirs(self.backup_dir, mode=0o700, exist_ok=True)
        name = "netprobe-%s-%d.tar.gz" % (__version__, time.time())
        path = os.path.join(self.backup_dir, name)
        with tarfile.open(path + ".tmp", "w:gz") as t:
            for n in APP_FILES + APP_DIRS:
                p = os.path.join(self.app_dir, n)
                if os.path.exists(p):
                    t.add(p, arcname="netprobe-%s/%s" % (__version__, n),
                          filter=lambda ti: None if "__pycache__" in ti.name else ti)
        os.replace(path + ".tmp", path)
        for old in self.backups()[KEEP_BACKUPS:]:
            os.unlink(os.path.join(self.backup_dir, old["name"]))
        self._log("backed up v%s to %s" % (__version__, path))
        return path

    def _swap(self, root):
        done = []
        for d in APP_DIRS:
            src, dst = os.path.join(root, d), os.path.join(self.app_dir, d)
            if not os.path.isdir(src) or (d not in REQUIRED and not os.path.exists(dst)):
                continue
            shutil.rmtree(dst + ".new", ignore_errors=True)
            shutil.copytree(src, dst + ".new", ignore=shutil.ignore_patterns("__pycache__"))
            if os.path.exists(dst):
                shutil.rmtree(dst + ".old", ignore_errors=True)
                os.rename(dst, dst + ".old")
            os.rename(dst + ".new", dst)
            done.append(d)
        for f in APP_FILES:
            src, dst = os.path.join(root, f), os.path.join(self.app_dir, f)
            if os.path.isfile(src) and (f in REQUIRED or os.path.exists(dst)):
                shutil.copy2(src, dst + ".new")
                os.replace(dst + ".new", dst)
                done.append(f)
        for d in APP_DIRS:
            shutil.rmtree(os.path.join(self.app_dir, d + ".old"), ignore_errors=True)
        return done

    def _install_archive(self, path, expect=None, allow_older=False):
        with tempfile.TemporaryDirectory(prefix="stage-", dir=self.backup_dir if os.path.isdir(
                self.backup_dir) else None) as stage:
            self._log("unpacking")
            root = self._extract(path, stage)
            new = _read_version(root)
            self._log("archive contains %s v%s" % (PRODUCT, new))
            if expect and new != expect:
                raise ValueError("expected v%s but the download contains v%s" % (expect, new))
            if not allow_older and not is_newer(new, __version__):
                raise ValueError("v%s is not newer than the running v%s" % (new, __version__))
            self._verify(root)
            backup = self._backup()
            self._log("installing v%s into %s" % (new, self.app_dir))
            try:
                self._swap(root)
            except Exception as e:
                self._log("install failed (%s): restoring the previous version" % e)
                with tempfile.TemporaryDirectory(dir=self.backup_dir) as st2:
                    self._swap(self._extract(backup, st2))
                raise
            self.state["installed"] = new
            self._log("installed v%s" % new)

    def _git_update(self, last):
        def git(*args):
            r = subprocess.run(["git", "-C", self.app_dir] + list(args), capture_output=True, text=True,
                               timeout=300)
            if r.returncode != 0:
                raise RuntimeError("git %s: %s" % (args[0], (r.stderr or r.stdout).strip()[:300]))
            return r.stdout.strip()
        if shutil.which("git") is None:
            raise RuntimeError("this probe runs from a git checkout but git is not installed")
        if git("status", "--porcelain", "--untracked-files=no"):
            raise RuntimeError("the git checkout in %s has local changes: commit or discard them first"
                               % self.app_dir)
        before = git("rev-parse", "HEAD")
        self._log("git checkout at %s: pulling the latest version" % before[:7])
        self._log((git("pull", "--ff-only") or "pulled").splitlines()[0])
        try:
            new = _read_version(self.app_dir)
            self._verify(self.app_dir)
        except Exception:
            git("reset", "--hard", before)
            self._log("returned the checkout to %s" % before[:7])
            raise
        self.state["installed"] = new
        self._log("now at v%s" % new)


def restart_process(delay=1.5):
    """Replace this process with a fresh one running the new code (same arguments, same PID, so a
    systemd service stays up). Listening sockets close on exec and the new process binds them again."""
    time.sleep(delay)
    sys.stdout.flush()
    sys.stderr.flush()
    # The web server marks its listening socket inheritable (for its own reloader): close it on exec,
    # or the new process cannot bind the port again.
    os.environ.pop("WERKZEUG_SERVER_FD", None)
    for fd in os.listdir("/proc/self/fd"):
        if int(fd) > 2:
            try:
                os.set_inheritable(int(fd), False)
            except OSError:
                pass
    os.execv(sys.executable, [sys.executable] + sys.argv)

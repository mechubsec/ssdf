"""scripts/deploy.sh against a fake guest: stubs on PATH, a temp directory as its filesystem."""

import hashlib
import os
import re
import shutil
import subprocess
import tomllib
from collections import Counter
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
UNIT_GLOBS = ("services/*/infra/*.service", "services/*/infra/*.timer")
SECRET = "s3cr3t-value-never-printed"

# The stubs exit non-zero on a wrong host, guest id, path or URL, and the ones run from
# a `bash -s` script drain stdin, as a careless real command would eat the rest of it.
STUBS = {
    "ssh": """[ "$1" = root@pve2.example.com ] || exit 9
[[ -z ${SSH_FAIL:-} || "$*" != *$SSH_FAIL* ]] || exit 255
shift; exec bash -c "$*"
""",
    "pct": """want=$GUEST; [ "$4" != clickhouse-client ] || want=701
[[ $1 == exec && $2 == "$want" && $3 == -- ]] || exit 9
shift 3; exec "$@"
""",
    "systemctl": """cat >/dev/null
echo "systemctl $*" >>"$STATE/log"
case $1 in
  enable) shift; for u; do [[ $u == --* ]] || echo "$u" >>"$STATE/enabled"; done ;;
  is-enabled) grep -qx -- "${@: -1}" "$STATE/enabled" 2>/dev/null ;;
  is-active) ! grep -qx -- "${@: -1}" "$STATE/inactive" 2>/dev/null ;;
  restart) [ ! -e "$STATE/restart_fails" ] ;;
esac""",
    "clickhouse-client": """[[ $2 == "SELECT DISTINCT migration_file FROM ssdf.migrations_applied" ]] || exit 9
[ ! -e "$STATE/ch_down" ] && cat "$STATE/applied"
""",
    "curl": """cat >/dev/null
port=30032; [ "$GUEST" != 703 ] || port=30033
[[ ${@: -1} == "https://192.0.2.1:$port/mcp" ]] || exit 9
[[ "$*" == *"--cacert $SSDF_DEPLOY_ROOT/etc/nginx/ssdf/ssdf-ca.crt "* ]] || exit 9
printf %s "${FAKE_HTTP:-401}"
""",
    "hostname": '[ "$1" = -I ] && echo 192.0.2.1',
    "uv": '[ ! -e "$STATE/uv_fails" ] || exit 1\n'
    "[[ $* == *'--only-group build'* ]] || { echo requests==1.0; exit; }\n"
    "[[ $PWD == */services/common ]] && echo hatchling==1.0",
    "git": """[[ -z ${GIT_FAIL:-} || "$*" != *$GIT_FAIL* ]] || exit 128
exec REAL_GIT "$@"
""".replace("REAL_GIT", shutil.which("git")),
}
PIP = """cat >/dev/null
echo "pip $*" >>"$STATE/log"
venv=${0%/bin/pip} prev= opt=${0%/*/bin/pip} args=" $* "
for arg; do
  case $prev in
    -r)
      want=${venv##*/}
      [[ $args != *" --target "* ]] || { want=build; grep -q hatchling "$arg" || exit 9; }
      [[ $arg == "$opt/src.new/.requirements/$want" && -f $arg ]] || exit 9
      [[ $args == *" --require-hashes --only-binary :all: "* ]] || exit 9 ;;
    --target)
      [[ $arg == "$opt/src.new/.build" ]] || exit 9
      [ ! -e "$STATE/build_fails" ] || exit 1
      mkdir -p "$arg" ;;
    -e)
      # The build backend comes from /opt/src/.build: nothing may be downloaded here.
      [[ $PIP_NO_INDEX == 1 && $PYTHONPATH == "$opt/src/.build" && -d $PYTHONPATH ]] || exit 9
      [[ $args == *" --no-build-isolation "* && -f $arg/pyproject.toml ]] || exit 9
      [ ! -e "$STATE/editable_fails" ] || exit 1 ;;
  esac
  prev=$arg
done
[ ! -e "$STATE/pip_fails" ]"""
# Every imported name must be a package in the tree that was just deployed.
PYTHON = """[[ $1 == -c && $2 == "import "* ]] || exit 9
names=${2#import }
for name in ${names//,/ }; do compgen -G "${0%/*/bin/python}/src/*/src/$name" >/dev/null || exit 1; done"""


def write(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)


def git(cwd: Path, *args: str) -> str:
    identity = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
    result = subprocess.run(
        ["git", *identity, *args], cwd=cwd, check=True, capture_output=True, text=True
    )
    return result.stdout.strip()


def publish(repo: Path) -> None:
    """Move origin's main to the repo's (a fetch from the origin's side, so no push hooks)."""
    git(repo.parent / "origin.git", "fetch", "-q", "../repo", "main:main")


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    """A repo holding the working tree's deployable files, with its own origin."""
    base = tmp_path_factory.mktemp("template")
    repo, origin = base / "repo", base / "origin.git"
    listed = git(
        REPO, "ls-files", "-co", "--exclude-standard", "services", "infra/clickhouse", "scripts"
    )
    for name in listed.splitlines():
        if (REPO / name).is_file():
            (repo / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO / name, repo / name)
    git(base, "init", "-q", "--bare", "-b", "main", str(origin))
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "base")
    git(repo, "remote", "add", "origin", "../origin.git")
    publish(repo)
    return base


class Lab:
    def __init__(self, base: Path):
        self.repo, self.guest, self.state = base / "repo", base / "guest", base / "state"
        self.bin = base / "bin"
        for name, body in STUBS.items():
            write(self.bin / name, f"#!/usr/bin/env bash\n{body}\n", 0o755)
        applied = [p.name for p in (self.repo / "infra/clickhouse").glob("[0-9]*_*.sql")]
        write(self.state / "applied", "\n".join(applied) + "\n")
        (self.guest / "etc/systemd/system").mkdir(parents=True)
        (self.guest / "opt").mkdir()
        services = ("entity", "topo", "health", "policy", "public-metrics")
        for venv in ("mcp", *services):
            write(self.guest / f"opt/ssdf-{venv}/bin/pip", f"#!/usr/bin/env bash\n{PIP}\n", 0o755)
            write(
                self.guest / f"opt/ssdf-{venv}/bin/python",
                f"#!/usr/bin/env bash\n{PYTHON}\n",
                0o755,
            )
        for env in ("ssdf-mcp/secrets.env", "ssdf-archiver/archiver.env"):
            # no final newline
            write(self.guest / "etc" / env, f"MCP_ALLOWED_HOSTS={SECRET}\nCH_HOST={SECRET}")
        write(self.guest / "etc/ssdf-checkpoint/checkpoint.env", f"CH_HOST={SECRET}\n")
        for service in (*services, "rule-usage", "flow-tuples"):
            examples = self.repo.glob(f"services/{service}/infra/ENV*.example")
            names = [n for p in examples for n in re.findall(r"^(\w+)=", p.read_text(), re.M)]
            body = "".join(f"{name}={SECRET}\n" for name in names or ["CH_HOST"])
            write(self.guest / f"etc/ssdf-{service}/ENV.local", body)

    def run(self, *args: str, **env: str) -> subprocess.CompletedProcess:
        full_env = {
            **os.environ,
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "STATE": str(self.state),
            "SSDF_DEPLOY_ROOT": str(self.guest),
            "GUEST": args[0] if args else "",
            **env,
        }
        full_env.pop("PVE_HOST_SSH", None)
        return subprocess.run(
            [str(self.repo / "scripts/deploy.sh"), *args],
            env=full_env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def deploy(self, *args: str) -> None:
        result = self.run(*args)
        assert result.returncode == 0, result.stdout + result.stderr

    def commit(self, path: str, text: str, push: bool = True) -> str:
        write(self.repo / path, text)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "change")
        if push:
            publish(self.repo)
        return git(self.repo, "rev-parse", "HEAD")

    def snapshot(self) -> dict:
        return {
            str(p.relative_to(self.guest)): (
                p.stat().st_mode,
                p.stat().st_mtime_ns,
                hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else "",
            )
            for p in self.guest.rglob("*")
        }

    def revision(self, tree: str = "src") -> str:
        return (self.guest / "opt" / tree / "REVISION").read_text().strip()

    def log(self) -> str:
        path = self.state / "log"
        return path.read_text() if path.exists() else ""


@pytest.fixture
def lab(template, tmp_path):
    shutil.copytree(template, tmp_path, dirs_exist_ok=True, symlinks=True)
    return Lab(tmp_path)


def assert_refused(lab: Lab, message: str, *args: str) -> None:
    before = lab.snapshot()
    result = lab.run(*args or ("702",))
    assert result.returncode == 2, result.stdout + result.stderr
    assert message in result.stderr
    assert lab.snapshot() == before


def test_deploy_puts_the_commit_on_the_guest(lab):
    lab.deploy("702")
    head = git(lab.repo, "rev-parse", "origin/main")
    assert (lab.guest / "opt/src/REVISION").read_text() == head + "\n"
    assert (lab.guest / "opt/src/mcp-query/src/ssdf_mcp_query/server.py").is_file()
    assert "pip install -q --require-hashes --only-binary :all: -r" in lab.log()
    assert "pip install -q --no-deps --no-build-isolation -e" in lab.log()
    assert "systemctl restart ssdf-mcp-query.service" in lab.log()
    assert (lab.guest / "opt/ssdf-mcp/.ssdf-requirements").is_file()

    (lab.state / "log").unlink()
    lab.deploy("702")  # nothing changed: no reinstall
    assert "pip " not in lab.log()


@pytest.mark.parametrize("failure", ["pip_fails", "build_fails"])
def test_failed_install_leaves_the_old_source(lab, failure):
    lab.deploy("702")
    previous = lab.revision()
    pyproject = (lab.repo / "services/mcp-query/pyproject.toml").read_text()
    lab.commit("services/mcp-query/pyproject.toml", pyproject + "\n# new dependency\n")
    (lab.state / failure).touch()

    result = lab.run("702")

    assert result.returncode == 1, result.stdout + result.stderr
    assert "running source is unchanged" in result.stderr
    assert "partly updated" in result.stderr
    assert lab.revision() == previous
    assert "# new dependency" not in (lab.guest / "opt/src/mcp-query/pyproject.toml").read_text()
    # The venv may be half installed, so even the old revision must run pip again.
    assert not (lab.guest / "opt/ssdf-mcp/.ssdf-requirements").exists()
    (lab.state / failure).unlink()
    (lab.state / "log").unlink()
    lab.deploy("702", "--rev", previous)
    assert "pip install -q --require-hashes --only-binary :all: -r" in lab.log()


@pytest.mark.parametrize(
    "failure", [{"SSH_FAIL": ".ssdf-requirements"}, {"SSH_FAIL": "src.new"}, {}]
)
def test_failure_before_the_swap_says_the_source_is_unchanged(lab, failure):
    lab.deploy("702")
    previous = lab.revision()
    lab.commit("services/mcp-query/src/new.py", "x = 1\n")
    if not failure:
        (lab.state / "uv_fails").touch()
    (lab.state / "log").unlink()

    result = lab.run("702", **failure)

    assert result.returncode == 1, result.stdout + result.stderr
    assert "running source is unchanged" in result.stderr
    assert "partly updated" not in result.stderr
    assert lab.revision() == previous
    assert lab.log() == ""


def test_ssh_failure_during_the_swap_says_to_rerun(lab):
    lab.deploy("702")
    previous = lab.revision()
    commit = lab.commit("services/mcp-query/src/new.py", "x = 1\n")

    result = lab.run("702", SSH_FAIL="/opt ")  # only the swap call is given /opt itself

    assert result.returncode == 1, result.stdout + result.stderr
    assert "swap may be incomplete" in result.stderr
    assert f"deploy.sh 702 --rev {commit}" in result.stderr
    assert "src.prev" not in result.stderr
    assert "unchanged" not in result.stderr
    assert lab.revision() == previous


def test_failed_editable_install_prints_the_rollback(lab):
    lab.deploy("702")
    previous = lab.revision()
    pyproject = (lab.repo / "services/mcp-query/pyproject.toml").read_text()
    lab.commit("services/mcp-query/pyproject.toml", pyproject + "\n# changed\n")
    (lab.state / "editable_fails").touch()

    result = lab.run("702")

    assert result.returncode == 1, result.stdout + result.stderr
    assert f"deploy.sh 702 --rev {previous}" in result.stderr
    assert not (lab.guest / "opt/ssdf-mcp/.ssdf-requirements").exists()


@pytest.mark.parametrize("retry_commits_again", [False, True])
def test_a_retry_keeps_the_last_good_tree(lab, retry_commits_again):
    lab.deploy("702")
    good = lab.revision()
    lab.commit("services/mcp-query/src/b.py", "x = 1\n")
    assert lab.run("702", FAKE_HTTP="200").returncode == 1
    if retry_commits_again:
        lab.commit("services/mcp-query/src/c.py", "x = 1\n")

    result = lab.run("702", FAKE_HTTP="200")

    assert result.returncode == 1
    assert f"deploy.sh 702 --rev {good}" in result.stderr
    assert lab.revision("src.prev") == good
    assert not (lab.guest / "opt/src.failed").exists()


def test_a_hand_copied_tree_is_kept_as_previous(lab):
    write(lab.guest / "opt/src/mcp-query/hand.py", "x = 1\n")
    result = lab.run("702", FAKE_HTTP="200")
    assert result.returncode == 1
    assert "by hand" in result.stderr
    assert (lab.guest / "opt/src.prev/mcp-query/hand.py").is_file()


@pytest.mark.parametrize(
    ("flag", "text"),
    [("restart_fails", ""), ("inactive", "ssdf-archiver.timer\n")],
)
def test_failure_after_the_swap_prints_the_rollback(lab, flag, text):
    lab.deploy("702")
    previous = lab.revision()
    lab.commit("services/mcp-query/src/new.py", "x = 1\n")
    write(lab.state / flag, text)

    result = lab.run("702")

    assert result.returncode == 1, result.stdout + result.stderr
    assert f"deploy.sh 702 --rev {previous}" in result.stderr
    assert not (lab.guest / "opt/src/.verified").exists()


@pytest.mark.parametrize("guest", ["703", "704"])
def test_every_guest_deploys(lab, guest):
    lab.deploy(guest)
    assert (lab.guest / "opt/src/.verified").is_file()
    assert lab.log().count("--target") == 1  # the build tools, once however many venvs


def test_the_build_backend_is_hash_pinned():
    """Reads the real files: a new backend or build requirement must be added to the pin."""
    for pyproject in REPO.glob("services/*/pyproject.toml"):
        build = tomllib.loads(pyproject.read_text())["build-system"]
        assert build == {"requires": ["hatchling"], "build-backend": "hatchling.build"}, pyproject
    lock = tomllib.loads((REPO / "services/common/uv.lock").read_text())
    packages = {package["name"]: package for package in lock["package"]}
    for name in ("hatchling", "editables"):
        assert all(wheel["hash"] for wheel in packages[name]["wheels"]), name


def test_failed_verification_prints_the_rollback(lab):
    lab.deploy("702")
    previous = (lab.guest / "opt/src/REVISION").read_text().strip()
    lab.commit("services/mcp-query/src/new.py", "x = 1\n")

    result = lab.run("702", FAKE_HTTP="200")

    assert result.returncode == 1
    assert f"deploy.sh 702 --rev {previous}" in result.stderr
    assert (lab.guest / "opt/src.prev/REVISION").read_text().strip() == previous
    lab.deploy("702", "--rev", previous)
    assert not (lab.guest / "opt/src/mcp-query/src/new.py").exists()


def test_local_edits_are_not_shipped(lab):
    write(lab.repo / "services/mcp-query/src/untracked.py", "x = 1\n")
    server = lab.repo / "services/mcp-query/src/ssdf_mcp_query/server.py"
    server.write_text(server.read_text() + "# local edit\n")
    lab.deploy("702")
    assert not (lab.guest / "opt/src/mcp-query/src/untracked.py").exists()
    shipped = lab.guest / "opt/src/mcp-query/src/ssdf_mcp_query/server.py"
    assert "# local edit" not in shipped.read_text()


def test_refuses_a_commit_not_on_main(lab):
    branch = lab.commit("services/mcp-query/src/branch.py", "x = 1\n", push=False)
    assert_refused(lab, "not on origin/main", "702", "--rev", branch)


def test_failing_migration_listing_stops_the_deploy(lab):
    before = lab.snapshot()
    result = lab.run("702", GIT_FAIL="ls-tree")
    assert result.returncode != 0, result.stdout + result.stderr
    assert lab.snapshot() == before


def test_commit_without_migrations_is_refused(lab):
    git(lab.repo, "rm", "-q", "infra/clickhouse/[0-9]*.sql")
    git(lab.repo, "commit", "-qm", "drop migrations")
    publish(lab.repo)
    assert_refused(lab, "no numbered migrations")


def test_unreachable_database_blocks_the_deploy(lab):
    (lab.state / "ch_down").touch()
    assert_refused(lab, "cannot read ssdf.migrations_applied")


def test_pending_migration_blocks_the_deploy(lab):
    lab.commit("infra/clickhouse/999_new.sql", "SELECT 1;\n")
    assert_refused(lab, "999_new.sql")
    check = lab.run("702", "--check")
    assert check.returncode == 1
    assert "migration 999_new.sql pending" in check.stdout


def test_placeholder_address_without_override_blocks_the_deploy(lab):
    write(lab.guest / "etc/ssdf-mcp/secrets.env", "CH_PASSWORD=x\n")
    assert_refused(lab, "env /etc/ssdf-mcp/secrets.env lacks CH_HOST")
    assert_refused(lab, "env /etc/ssdf-mcp/secrets.env lacks MCP_ALLOWED_HOSTS")
    check = lab.run("702", "--check")
    assert "env /etc/ssdf-mcp/secrets.env lacks CH_HOST" in check.stdout.splitlines()


def test_missing_environment_file_blocks_the_deploy(lab):
    (lab.guest / "etc/ssdf-rule-usage/ENV.local").unlink()
    assert_refused(lab, "env /etc/ssdf-rule-usage/ENV.local missing", "704")
    check = lab.run("704", "--check")
    assert "env /etc/ssdf-rule-usage/ENV.local missing" in check.stdout.splitlines()


@pytest.mark.parametrize("guest", ["702", "704"])
def test_check_is_clean_after_a_deploy(lab, guest):
    write(lab.guest / "etc/systemd/system/ssdf-mcp-query.service.d/edge.conf", "[Service]\n")
    lab.deploy(guest)
    write(lab.guest / "opt/src/common/src/__pycache__/a.pyc", "")
    write(lab.guest / "opt/src/common/src/ssdf_common.egg-info/PKG-INFO", "")
    result = lab.run(guest, "--check")
    assert (result.returncode, result.stdout) == (0, ""), result.stderr


def test_check_lists_extra_files(lab):
    lab.deploy("702")
    write(lab.guest / "opt/src/mcp-query/src/junos.py.bak-20260819", "old\n")
    (lab.guest / "opt/src/policy/uv.lock").unlink()
    write(lab.guest / "opt/src/common/pyproject.toml", "changed\n")
    write(lab.guest / "etc/systemd/system/ssdf-archiver.service", "changed\n")
    (lab.guest / "etc/systemd/system/ssdf-checkpoint.timer").unlink()
    drop_in = "etc/systemd/system/ssdf-mcp-query.service.d/hand.conf"
    write(lab.guest / drop_in, "[Service]\n")
    (lab.state / "enabled").write_text("ssdf-checkpoint.timer\n")
    write(lab.guest / "opt/src/.hidden-note", "x\n")
    write(lab.guest / "opt/src/topo/old.py", "x\n")

    result = lab.run("702", "--check")

    assert result.returncode == 1
    assert sorted(result.stdout.splitlines()) == sorted(
        [
            "extra mcp-query/src/junos.py.bak-20260819",
            "missing policy/uv.lock",
            "differs common/pyproject.toml",
            "unit ssdf-archiver.service differs",
            "unit ssdf-checkpoint.timer missing",
            f"drop-in /{drop_in}",
            "timer ssdf-archiver.timer not enabled",
            "extra .hidden-note",
            "extra topo",
        ]
    )
    assert "did not complete" not in result.stderr


def test_check_that_breaks_off_says_so(lab):
    lab.deploy("702")
    result = lab.run("702", "--check", SSH_FAIL="REVISION")  # the /opt/src listing call
    assert result.returncode == 1, result.stdout + result.stderr
    assert "FAIL: the check did not complete" in result.stderr


def test_check_changes_nothing(lab):
    lab.deploy("702")
    write(lab.guest / "opt/src/mcp-query/src/extra.py", "x\n")
    lab.commit("services/mcp-query/src/new.py", "x = 1\n")
    (lab.state / "log").unlink()
    before = lab.snapshot()

    assert lab.run("702", "--check").returncode == 1

    assert lab.snapshot() == before
    assert all(line.startswith("systemctl is-") for line in lab.log().splitlines()), lab.log()


def test_env_check_prints_names_only(lab):
    write(lab.guest / "etc/ssdf-entity/ENV.local", f"CH_HOST={SECRET}\n")
    result = lab.run("704", "--check")
    assert "env /etc/ssdf-entity/ENV.local lacks CH_PASSWORD" in result.stdout.splitlines()
    assert SECRET not in result.stdout + result.stderr


def test_every_unit_is_deployed_exactly_once(lab):
    installed = Counter()
    systemd = lab.guest / "etc/systemd/system"
    for guest in ("702", "703", "704"):
        lab.deploy(guest)
        for unit in systemd.iterdir():
            installed[unit.name] += 1
            unit.unlink()
    assert installed == Counter(p.name for glob in UNIT_GLOBS for p in REPO.glob(glob))


@pytest.mark.parametrize("args", [(), ("701",), ("702", "--bogus"), ("702", "--rev")])
def test_usage_errors(lab, args):
    assert lab.run(*args).returncode == 2

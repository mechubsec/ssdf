"""Every ${X_PW} / ${VIEW_PSEUDONYM_KEY_*} a migration substitutes must be defined by
the README step that writes /etc/ssdf/migrate-secrets.env, or a fresh install fails closed."""

import pathlib
import re
import subprocess

_CLICKHOUSE = pathlib.Path(__file__).resolve().parents[3] / "infra" / "clickhouse"
_PLACEHOLDER = re.compile(r"\$\{((?:[A-Z_]+_PW)|(?:VIEW_PSEUDONYM_KEY_[A-Z]+))[}:]")


def _generated_secrets() -> dict[str, str]:
    """Run the README's own generator and return the variables it writes."""
    readme = (_CLICKHOUSE / "README.md").read_text()
    block = re.search(
        r"^(\{ for name in .*?^\}) > /etc/ssdf/migrate-secrets\.env", readme, re.S | re.M
    )
    assert block, "migrate-secrets.env generator not found in README"
    output = subprocess.run(
        ["sh", "-c", block.group(1)], capture_output=True, text=True, check=True
    ).stdout
    return dict(line.split("=", 1) for line in output.splitlines())


def test_readme_generates_every_migration_secret():
    used = set()
    for sql in _CLICKHOUSE.glob("[0-9]*.sql"):
        used |= set(_PLACEHOLDER.findall(sql.read_text()))
    assert used, "no placeholders found; the pattern is broken"
    secrets = _generated_secrets()
    assert used - secrets.keys() == set()
    assert all(secrets.values())
    for name in ("VIEW_PSEUDONYM_KEY_HI", "VIEW_PSEUDONYM_KEY_LO"):
        assert 0 <= int(secrets[name]) < 2**64

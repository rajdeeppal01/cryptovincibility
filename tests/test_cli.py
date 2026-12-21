import json
from pathlib import Path

from cryptovincibility.cli import main


def test_cli_full_lifecycle_on_sqlite(tmp_path: Path, capsys) -> None:
    policy = str(tmp_path / "policy.json")
    keyring = str(tmp_path / "keyring.json")
    db = str(tmp_path / "vault.db")

    # 1. Init with aes-128-gcm
    assert main(["init", "--policy", policy, "--keyring", keyring, "--alg", "aes-128-gcm", "--kid", "kek-1"]) == 0
    capsys.readouterr()

    # 2. Encrypt two records
    assert main(["encrypt", "--policy", policy, "--keyring", keyring, "--db", db, "--id", "r1", "--data", "alpha"]) == 0
    assert main(["encrypt", "--policy", policy, "--keyring", keyring, "--db", db, "--id", "r2", "--data", "beta"]) == 0
    capsys.readouterr()

    # 3. Inventory shows 2 aes-128-gcm records
    assert main(["inventory", "--db", db]) == 0
    inv = json.loads(capsys.readouterr().out)
    assert inv == {"aes-128-gcm": 2}

    # 4. Promote to chacha20-poly1305 + kw-x25519-mlkem768
    assert main(["promote", "--policy", policy, "--keyring", keyring, "--alg", "chacha20-poly1305", "--kid", "kek-2"]) == 0
    capsys.readouterr()

    # 5. Batch migrate
    assert main(["migrate", "--policy", policy, "--keyring", keyring, "--db", db]) == 0
    mig = json.loads(capsys.readouterr().out)
    assert mig["upgraded"] == 2
    assert mig["after"] == {"chacha20-poly1305": 2}

    # 6. Revoke aes-128-gcm and verify decrypt still works
    assert main(["revoke", "--policy", policy, "--alg", "aes-128-gcm"]) == 0
    capsys.readouterr()

    assert main(["decrypt", "--policy", policy, "--keyring", keyring, "--db", db, "--id", "r1"]) == 0
    assert capsys.readouterr().out.strip() == "alpha"

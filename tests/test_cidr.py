import os
import subprocess

import pytest


def test_help_output():
    result = subprocess.run(["cidre", "--help"], capture_output=True, text=True)
    assert result.returncode == 0
    assert "usage: cidre [-h] {cidr,firewall} ..." in result.stdout


@pytest.mark.network
def test_cidr_pull():
    result = subprocess.run(["cidre", "cidr", "pull"], capture_output=True, text=True)
    assert result.returncode == 0
    assert (
        "💡 Pulling ranges from RIRs to compile CIDRs with disabled merging..."
        in result.stdout
    )
    assert "Pulling complete ✅" in result.stdout


@pytest.mark.network
def test_cidr_pull_with_merging():
    result = subprocess.run(
        ["cidre", "cidr", "pull", "--merge"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert (
        "💡 Pulling ranges from RIRs to compile CIDRs with enabled merging..."
        in result.stdout
    )
    assert "Pulling complete ✅" in result.stdout


@pytest.mark.network
def test_cidr_count():
    result = subprocess.run(
        ["cidre", "cidr", "pull", "--merge"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0

    result = subprocess.run(
        ["cidre", "cidr", "count"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert "US: " in result.stdout
    assert "RU: " in result.stdout


@pytest.mark.network
@pytest.mark.skipif(
    os.environ.get("CIDRE_FIREWALL_TESTS") != "1",
    reason="Changes the host firewall and needs root; set CIDRE_FIREWALL_TESTS=1 to run.",
)
def test_firewall_reject():
    result = subprocess.run(
        ["cidre", "cidr", "pull", "--merge"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0

    result = subprocess.run(
        ["cidre", "firewall", "reject", "ru"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert (
        "💡 Applying 'reject' action to 'ufw' firewall for RU countries"
        in result.stdout
    )

import ipaddress

from pathlib import Path
from typing import List, Optional

IP_VERSIONS = {"ipv4": 4, "ipv6": 6}


class InvalidCidrFile(ValueError):
    """Raised when a CIDR file holds something other than CIDRs of its IP version."""


def is_country_code(value: str) -> bool:
    """Two ASCII letters, nothing else: safe to use as a file name."""
    return len(value) == 2 and value.isascii() and value.isalpha()


def cidr_path(base_folder: str, ip_version: str, country_code: str) -> Path:
    if ip_version not in IP_VERSIONS:
        raise ValueError(f"Unknown IP version: {ip_version}")
    if not is_country_code(country_code):
        raise ValueError(f"Invalid country code: {country_code!r}")

    return Path(base_folder) / ip_version / f"{country_code.lower()}.cidr"


def read_cidrs(path: Path, ip_version: str) -> Optional[List[str]]:
    """Read and validate a CIDR file.

    Returns None when the file does not exist. Every non-blank line must be a
    network of the file's IP version; anything else raises InvalidCidrFile, so a
    tampered or corrupted store can never reach a firewall command.
    """
    if not path.is_file():
        return None

    expected_version = IP_VERSIONS[ip_version]
    cidrs = []

    try:
        with open(path, "r", encoding="ascii", errors="strict") as f:
            lines = f.readlines()
    except UnicodeDecodeError as e:
        raise InvalidCidrFile(f"{path}: contains non-ASCII bytes ({e})") from None

    for line_no, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line:
            continue

        try:
            network = ipaddress.ip_network(line, strict=True)
        except ValueError as e:
            raise InvalidCidrFile(
                f"{path}:{line_no}: not a valid CIDR ({e})"
            ) from None

        if network.version != expected_version:
            raise InvalidCidrFile(
                f"{path}:{line_no}: {network} is not an {ip_version} network"
            )

        # Use the canonical form, never the raw text from the file.
        cidrs.append(str(network))

    return cidrs

import logging
import shutil
import subprocess

from typing import List

from cidre.cidrs.cidr_file import cidr_path, read_cidrs

IPTABLES_ACTIONS = {
    "deny": "DROP",
    "reject": "REJECT",
    "allow": "ACCEPT",
}


class IpTablesFirewall:
    def __init__(self, base_folder: str):
        self.__base_folder = base_folder
        self.__logger = logging.getLogger(self.__class__.__name__)

    def apply(self, action: str, country_codes: List[str]) -> bool:
        if action not in IPTABLES_ACTIONS:
            raise ValueError(
                f"Unknown action {action!r}. Choose from {tuple(IPTABLES_ACTIONS)}."
            )

        if not shutil.which("ipset") or not shutil.which("iptables"):
            self.__logger.error(
                "Error: ipset or iptables is not installed on this system."
            )
            self.__logger.error(
                "You can install them with: `sudo apt install ipset iptables`"
            )
            return False

        ok = True
        for country_code in country_codes:
            ok = self.__apply_one(action, country_code.lower()) and ok

        return ok

    def __apply_one(self, action: str, country_code: str) -> bool:
        # Read and validate both files before touching the firewall.
        to_apply = {}
        for ip_version in ["ipv4", "ipv6"]:
            cidr_file = cidr_path(self.__base_folder, ip_version, country_code)
            cidr_blocks = read_cidrs(cidr_file, ip_version)

            if not cidr_blocks:
                state = "not found" if cidr_blocks is None else "empty"
                self.__logger.warning(
                    f"Warning: {ip_version} CIDR file {state} for "
                    f"{country_code.upper()} ({cidr_file}); skipping {ip_version}."
                )
                continue

            to_apply[ip_version] = cidr_blocks

        if not to_apply:
            self.__logger.error(
                f"Error: no CIDRs applied for {country_code.upper()}. "
                "You can pull them with: `cidre cidr pull --merge`"
            )
            return False

        for ip_version, cidr_blocks in to_apply.items():
            set_name = f"cidre_{country_code}_blocklist_{ip_version}"

            self.__create_ipset(set_name, ip_version)
            self.__add_to_ipset(set_name, cidr_blocks)
            self.__apply_iptables(set_name, action, ip_version)

        return True

    def __create_ipset(self, set_name: str, ip_version: str):
        self.__logger.info(f"🛠 Creating IPSet {set_name} (if not exists)...")

        family = "inet" if ip_version == "ipv4" else "inet6"
        subprocess.run(
            ["ipset", "create", set_name, "hash:net", "family", family, "-exist"],
            check=True,
        )

    def __add_to_ipset(self, set_name: str, cidr_blocks: List[str]):
        self.__logger.info(f"IPSet ({set_name}): Adding {len(cidr_blocks)} CIDRs...")

        for cidr in cidr_blocks:
            subprocess.run(["ipset", "add", set_name, cidr, "-exist"], check=True)

            self.__logger.debug(f"IPSet ({set_name}): Added {cidr}")

    def __apply_iptables(self, set_name: str, action: str, ip_version: str):
        binary = "iptables" if ip_version == "ipv4" else "ip6tables"
        rule = [
            "INPUT",
            "-m",
            "set",
            "--match-set",
            set_name,
            "src",
            "-j",
            IPTABLES_ACTIONS[action],
        ]

        # Skip if the rule is already there, so re-running doesn't stack duplicates.
        exists = subprocess.run(
            [binary, "-C", *rule],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if exists.returncode == 0:
            self.__logger.info(f"{binary} rule for {set_name} already present.")
            return

        self.__logger.info(f"Applying {binary} rule: {action.upper()} for {set_name}...")
        subprocess.run([binary, "-I", *rule], check=True)

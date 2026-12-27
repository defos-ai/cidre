import logging
import subprocess
import shutil

from typing import List

from cidre.cidrs.cidr_file import cidr_path, read_cidrs

ACTIONS = ("allow", "deny", "reject")


class UfwFirewall:
    def __init__(self, base_folder: str):
        self.__base_folder = base_folder
        self.__logger = logging.getLogger(self.__class__.__name__)

    def apply(self, action: str, country_codes: List[str]) -> bool:
        if action not in ACTIONS:
            raise ValueError(f"Unknown action {action!r}. Choose from {ACTIONS}.")

        if not shutil.which("ufw"):
            self.__logger.error("Error: UFW is not installed on this system.")
            self.__logger.error("You can install it with: `sudo apt install ufw`")
            return False

        ok = True
        for country_code in country_codes:
            ok = self.__apply_one(action, country_code) and ok

        return ok

    def __apply_one(self, action: str, country_code: str) -> bool:
        applied = 0

        # Read and validate both files before touching the firewall, so an invalid
        # file never leaves a country half-applied.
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

        for ip_version, cidr_blocks in to_apply.items():
            for cidr in cidr_blocks:
                command = ["ufw", action, "from", cidr]
                self.__logger.info(f"Executing: {' '.join(command)}")
                subprocess.run(command, check=True)
                applied += 1

        if not applied:
            self.__logger.error(
                f"Error: no CIDRs applied for {country_code.upper()}. "
                "You can pull them with: `cidre cidr pull --merge`"
            )
            return False

        return True

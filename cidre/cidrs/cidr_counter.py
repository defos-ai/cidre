import logging
import ipaddress

from cidre.cidrs.cidr_file import cidr_path, read_cidrs
from typing import List, Dict
from collections import defaultdict


class CidrCounter:
    def __init__(self, base_folder: str):
        self.__base_folder = base_folder
        self.__logger = logging.getLogger(self.__class__.__name__)

    def count(self, country_codes: List[str]) -> Dict[str, int]:
        total = defaultdict(int)

        for country_code in country_codes:
            for ip_version in ["ipv4", "ipv6"]:
                cidr_blocks = read_cidrs(
                    cidr_path(self.__base_folder, ip_version, country_code),
                    ip_version,
                )

                if not cidr_blocks:
                    continue

                for cidr in cidr_blocks:
                    count = ipaddress.ip_network(cidr).num_addresses
                    total[country_code] += count

        if not total:
            joined_countries = ",".join(country_codes)
            self.__logger.error(f"Error: CIDR files not found for {joined_countries}.")
            self.__logger.error("You can pull it with: `cidre cidr pull --merge`")
            return {}

        return dict(sorted(total.items(), key=lambda item: -item[1]))

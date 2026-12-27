import logging
import time

import requests
import ipaddress
import netaddr
import collections

from datetime import datetime, timezone
from typing import Dict, List, Set

from cidre.cidrs.cidr_file import is_country_code

RIRS = {
    "afrinic": "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
    "apnic": "https://ftp.apnic.net/pub/stats/apnic/delegated-apnic-extended-latest",
    "arin": "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
    "lacnic": "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
    "ripencc": "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
}

# Copies hosted by another RIR, tried when the registry's own server fails.
# AFRINIC's server is often too slow to answer within the timeout.
MIRRORS = {
    "afrinic": "https://ftp.ripe.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
}

# Files are published daily; an older mirrored copy means the mirror stopped syncing.
MIRROR_MAX_AGE_DAYS = 7

# Pause before each retry, once the registry and its mirror have both failed.
RETRY_DELAYS = (5, 15, 30)


class RirFetchError(Exception):
    """Raised when one or more RIRs could not be pulled."""


class InvalidMirror(requests.RequestException):
    """Raised when a mirrored file is not a complete, recent copy."""


def check_mirror(registry: str, lines: List[str]):
    """Check a mirrored file against its own header.

    Header: version|registry|serial|records|startdate|enddate|UTCoffset
    """
    rows = [line for line in lines if line.strip() and not line.startswith("#")]
    header = rows[0].split("|") if rows else []

    try:
        name, expected = header[1], int(header[3])
        published = datetime.strptime(header[5], "%Y%m%d").date()
    except (IndexError, ValueError):
        raise InvalidMirror("mirror has no valid header") from None

    if name != registry:
        raise InvalidMirror(f"mirror holds {name!r} data, expected {registry!r}")

    age = (datetime.now(timezone.utc).date() - published).days
    if age > MIRROR_MAX_AGE_DAYS:
        raise InvalidMirror(f"mirror is {age} days old")

    records = sum(not row.endswith("|summary") for row in rows[1:])
    if records != expected:
        raise InvalidMirror(f"mirror has {records} records, expected {expected}")


class RirFetcher:
    def __init__(self, merge: bool, proxy: str | None):
        self.__logger = logging.getLogger(self.__class__.__name__)
        self.__merge = merge
        self.__proxy = proxy

    def fetch(self):
        data = self.__fetch()

        cidrs = self.__convert_to_cidrs(data)

        if not self.__merge:
            return cidrs

        merged = self.__merge_cidrs(cidrs)

        return merged

    def __fetch(self) -> Dict[str, List[str]]:
        sources = RIRS

        # The proxies mapping is keyed by the scheme of the *target* URL, and every
        # RIR URL is HTTPS, so the proxy must be registered for "https" too.
        proxies = (
            {"http": self.__proxy, "https": self.__proxy} if self.__proxy else None
        )

        data = {}
        failed = []
        for registry, url in sources.items():
            self.__logger.info(
                f"Pulling IP ranges from {registry}.", extra={"registry": registry}
            )
            lines = self.__fetch_one(registry, url, proxies)
            if lines is None:
                failed.append(registry)
            else:
                data[registry] = lines

        # A partial dataset would overwrite every country that also appears in the
        # registries that did respond with truncated data, so refuse to continue.
        if failed:
            raise RirFetchError(
                f"Failed to pull data from: {', '.join(failed)}. "
                "Nothing was saved, to avoid writing incomplete CIDRs."
            )

        return data

    def __fetch_one(
        self, registry: str, url: str, proxies: Dict[str, str] | None
    ) -> List[str] | None:
        attempts = len(RETRY_DELAYS) + 1
        sources = [url]
        if registry in MIRRORS:
            sources.append(MIRRORS[registry])

        for attempt in range(1, attempts + 1):
            for source in list(sources):
                try:
                    response = requests.get(source, timeout=30, proxies=proxies)
                    response.raise_for_status()
                    lines = response.text.splitlines()
                    if not lines:
                        raise requests.RequestException(f"Empty response from {source}")
                    if source != url:
                        check_mirror(registry, lines)
                        self.__logger.info(f"Using the mirror of {registry}: {source}")
                    return lines
                except requests.RequestException as e:
                    self.__logger.warning(
                        f"Pulling {registry} from {source} failed "
                        f"(attempt {attempt}/{attempts}): {type(e).__name__}: {e}",
                        extra={"registry": registry},
                    )
                    status = getattr(getattr(e, "response", None), "status_code", None)
                    # A client error (other than rate limiting) won't fix itself.
                    if status is not None and 400 <= status < 500 and status != 429:
                        sources.remove(source)

            if not sources or attempt == attempts:
                break

            delay = RETRY_DELAYS[attempt - 1]
            self.__logger.warning(f"Retrying {registry} in {delay}s.")
            time.sleep(delay)

        self.__logger.error(
            f"Error pulling {registry} data.", extra={"registry": registry}
        )
        return None

    def __convert_to_cidrs(
        self, data: Dict[str, List[str]]
    ) -> Dict[str, Dict[str, Set]]:

        self.__logger.info("Compliling pulled IP ranges into CIDRs.")

        country_cidrs = collections.defaultdict(lambda: {"ipv4": set(), "ipv6": set()})
        invalid_codes = set()

        for _, lines in data.items():
            for line in lines:
                parts = line.split("|")
                if len(parts) < 7:
                    continue

                _registry, cc, ip_version, start_ip, value, _date, status = parts[:7]

                if status != "allocated" and status != "assigned":
                    continue

                # The country code becomes a file name, so never trust it as-is.
                if not is_country_code(cc):
                    invalid_codes.add(cc)
                    continue
                cc = cc.upper()

                try:
                    count = int(value)
                    start_ip_obj = ipaddress.ip_address(start_ip)
                    end_ip_obj = ipaddress.ip_address(int(start_ip_obj) + count - 1)

                    cidr_blocks = netaddr.iprange_to_cidrs(
                        str(start_ip_obj),
                        str(end_ip_obj),
                    )

                    if ip_version == "ipv4":
                        country_cidrs[cc]["ipv4"].update(cidr_blocks)
                    elif ip_version == "ipv6":
                        country_cidrs[cc]["ipv6"].update(cidr_blocks)
                except ValueError:
                    continue

        if invalid_codes:
            shown = ", ".join(sorted(repr(c) for c in invalid_codes)[:5])
            self.__logger.warning(
                f"Skipped records with {len(invalid_codes)} invalid country "
                f"code(s): {shown}"
            )

        return country_cidrs

    def __merge_cidrs(
        self, cidrs: Dict[str, Dict[str, Set]]
    ) -> Dict[str, Dict[str, Set]]:
        self.__logger.info("Merging compiled CIDRs.")

        merged_cidrs = {}

        for cc, networks in cidrs.items():
            merged_cidrs[cc] = {
                "ipv4": sorted(netaddr.IPSet(networks["ipv4"]).iter_cidrs()),
                "ipv6": sorted(netaddr.IPSet(networks["ipv6"]).iter_cidrs()),
            }

        return merged_cidrs

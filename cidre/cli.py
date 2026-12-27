#!/usr/bin/env python3

import argparse
import logging
import sys

from urllib.parse import urlsplit

from cidre import (
    rir_fetcher,
    cidr_store,
    countries,
    ufw_firewall,
    iptables_firewall,
    cidr_counter,
)

from cidre.cidrs.cidr_file import InvalidCidrFile

from typing import List, Dict
from enum import Enum


class Firewall(str, Enum):
    UFW = "ufw"
    IPTABLES = "iptables"


def country_code(value: str):
    value = value.upper()
    if value not in countries.ISO_3166_1_ALPHA_2_CODES:
        raise argparse.ArgumentTypeError(
            f"Invalid country code: {value}. Choose from {', '.join(countries.ISO_3166_1_ALPHA_2_CODES)}"
        )
    return value


def proxy_url(value: str) -> str | None:
    """Validate --proxy without echoing it back: it usually holds credentials."""
    value = value.strip()
    if not value:
        return None

    # Like requests, treat a bare "user:pass@host:port" as an HTTP proxy.
    candidate = value if "://" in value else f"http://{value}"

    try:
        parts = urlsplit(candidate)
        port = parts.port
    except ValueError:
        parts, port = None, None

    if (
        parts is None
        or parts.scheme not in ("http", "https")
        or not parts.hostname
        or port is None
        or parts.path not in ("", "/")
    ):
        raise argparse.ArgumentTypeError(
            "Invalid proxy URL (value hidden). "
            "Expected http(s)://[user:password@]host:port."
        )

    return candidate


def pull(merge: bool, proxy: str | None, store: str) -> bool:

    try:
        cidrs = rir_fetcher.RirFetcher(merge, proxy).fetch()

        cidr_store.FsCidrStore(store).save(cidrs)

        return True
    except rir_fetcher.RirFetchError as e:
        logging.getLogger(__name__).error(str(e))

        return False
    except:
        logger = logging.getLogger(__name__)
        logger.exception(
            "Yikes! Unhandled exception. Shame on us! File ticket: https://github.com/defos-ai/cidre/issues/new"
        )

        return False


def count(country_codes: List[str], store: str) -> Dict[str, Dict[str, int]]:
    try:
        return cidr_counter.CidrCounter(store).count(
            country_codes or countries.ISO_3166_1_ALPHA_2_CODES
        )
    except:
        logger = logging.getLogger(__name__)
        logger.exception(
            "Yikes! Unhandled exception. Shame on us! File ticket: https://github.com/defos-ai/cidre/issues/new"
        )

        return {}


def apply(firewall: Firewall, action: str, countries: List[str], store: str) -> bool:
    try:
        if firewall == Firewall.UFW:
            ufw = ufw_firewall.UfwFirewall(store)

            return ufw.apply(action, countries)

        if firewall == Firewall.IPTABLES:
            iptables = iptables_firewall.IpTablesFirewall(store)

            return iptables.apply(action, countries)
    except InvalidCidrFile as e:
        logging.getLogger(__name__).error(
            f"Refusing to apply rules: {e}. Re-pull with: `cidre cidr pull --merge`"
        )

        return False
    except:
        logger = logging.getLogger(__name__)
        logger.exception(
            "Yikes! Unhandled exception. Shame on us! File ticket: https://github.com/defos-ai/cidre/issues/new"
        )

        return False


def print_title(parser: argparse.ArgumentParser):
    print(
        r"""
 ____  _____ _____ ___  ____    _    ____ ___ ____  ____  _____
|  _ \| ____|  ___/ _ \/ ___|  | |  / ___|_ _|  _ \|  _ \| ____|
| | | |  _| | |_ | | | \___ \  | | | |    | || | | | |_) |  _|
| |_| | |___|  _|| |_| |___) | | | | |___ | || |_| |  _ <| |___
|____/|_____|_|   \___/|____/  | |  \____|___|____/|_| \_\_____|
                               |_|

DEFOS | CIDRE: compile CIDRs from AFRINIC, APNIC, ARIN, LACNIC and RIPENCC.
See more: https://github.com/defos-ai/cidre
        """
    )

    parser.print_help()


def main():
    parser = argparse.ArgumentParser()

    subparsers = parser.add_subparsers(dest="command")

    cidr_parser = subparsers.add_parser("cidr", help="Pulls the CIDRs from RIRs")
    firewall_parser = subparsers.add_parser(
        "firewall", help="Choose from {accept, deny, reject}"
    )

    cidr_subcommand = cidr_parser.add_subparsers(dest="cidre_subcommand")
    firewall_subparser = firewall_parser.add_subparsers(dest="firewall_subcommand")

    pull_parser = cidr_subcommand.add_parser("pull", help="Pulls the CIDRs from RIRs")

    pull_parser.add_argument(
        "-m",
        "--merge",
        action="store_true",
        help="Merge CIDR blocks for efficiency",
    )
    pull_parser.add_argument(
        "-p",
        "--proxy",
        type=proxy_url,
        help="The proxy to make requests RIRs",
    )
    pull_parser.add_argument(
        "-cs",
        "--cidr-store",
        dest="cidr_store",
        type=str,
        default="./output/cidr",
        help="The path to store CIDRs. Default: './output/cidr'.",
    )

    count_parser = cidr_subcommand.add_parser("count", help="Counts amount of IPs")

    count_parser.add_argument(
        "countries",
        nargs="*",
        type=country_code,
        help="The countries (ISO 3166-1 alpha-2 code).",
    )

    count_parser.add_argument(
        "-cs",
        "--cidr-store",
        dest="cidr_store",
        type=str,
        default="./output/cidr",
        help="The path to store CIDRs. Default: './output/cidr'.",
    )

    for action in ["allow", "deny", "reject"]:
        firewall_parser = firewall_subparser.add_parser(
            action,
            help=f"Applies '{action}' action to country's CIDRs in firewall.",
        )

        firewall_parser.add_argument(
            "countries",
            nargs="+",
            type=country_code,
            help="The countries (ISO 3166-1 alpha-2 code).",
        )

        firewall_parser.add_argument(
            "-f",
            "--firewall",
            type=Firewall,
            choices=[Firewall.UFW, Firewall.IPTABLES],
            default=Firewall.UFW,
            help="The firewall for adding rules. Default: 'ufw'.",
        )

        firewall_parser.add_argument(
            "-cs",
            "--cidr-store",
            dest="cidr_store",
            type=str,
            default="./output/cidr",
            help="The path to store CIDRs. Default: './output/cidr'.",
        )

    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(message)s")

    if args.command == "cidr":
        if args.cidre_subcommand == "pull":
            is_merge_enabled = "enabled" if args.merge else "disabled"
            print(
                f"💡 Pulling ranges from RIRs to compile CIDRs with {is_merge_enabled} merging...",
                end="\n\n",
            )
            success = pull(args.merge, args.proxy, args.cidr_store)
            print("")

            if success:
                print("Pulling complete ✅")
            else:
                print("Oh no! Pulling failed ❌")
                sys.exit(1)
        elif args.cidre_subcommand == "count":
            counter = count(args.countries, args.cidr_store)
            total = 0

            if counter:
                for country, per_country in counter.items():
                    print(f"{country}: {per_country}")
                    total += per_country

                print(f"Total: {total}")
            else:
                print("Oh no! Counting failed ❌")
                sys.exit(1)
        else:
            print_title(cidr_parser)
    elif args.command == "firewall":
        if args.firewall_subcommand in ["allow", "deny", "reject"]:
            joined_countries = ", ".join(args.countries)
            print(
                f"💡 Applying '{args.firewall_subcommand}' action to '{args.firewall.value}' firewall for {joined_countries} countries...",
                end="\n\n",
            )
            success = apply(
                args.firewall, args.firewall_subcommand, args.countries, args.cidr_store
            )
            print("")

            if success:
                print("Applying complete ✅")
            else:
                print("Oh no! Applying failed ❌")
                print("")
                sys.exit(1)

            print("")
        else:
            print_title(firewall_parser)
    else:
        print_title(parser)


if __name__ == "__main__":
    main()

import os
import logging
import tempfile

from pathlib import Path

from typing import Dict, Iterable, Set

from cidre.cidrs.cidr_file import IP_VERSIONS, cidr_path


class FsCidrStore:
    def __init__(self, base_folder: str):
        self.__logger = logging.getLogger(self.__class__.__name__)
        self.__base_path = Path(base_folder)

    def save(self, cidrs: Dict[str, Dict[str, Set]]):
        self.__logger.info(
            f"Saving CIDRs into {self.__base_path}/* path.",
            extra={"base_path": str(self.__base_path)},
        )
        for cc, networks in sorted(cidrs.items()):
            for ip_version in IP_VERSIONS:
                # cidr_path rejects anything but a two-letter code, so a crafted
                # country field can never point outside the store.
                filename = cidr_path(str(self.__base_path), ip_version, cc)
                os.makedirs(filename.parent, exist_ok=True)
                self.__write_atomically(filename, networks[ip_version])
                self.__logger.debug(
                    f"Data saved to {filename}", extra={"filename": str(filename)}
                )

    @staticmethod
    def __write_atomically(filename: Path, networks: Iterable):
        # Write to a temporary file next to the target, then swap it in, so a crash
        # never leaves a half-written list for the firewall to apply.
        fd, tmp_name = tempfile.mkstemp(
            dir=filename.parent, prefix=f".{filename.name}.", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="ascii") as f:
                for network in networks:
                    f.write(f"{network}\n")
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp_name, 0o644)
            os.replace(tmp_name, filename)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass
            raise

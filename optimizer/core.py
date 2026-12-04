"""Application metadata and display formatting."""

import logging

APP = "clxtch Optimizer"
VERSION = "0.1.2"
COPYRIGHT = "Copyright © 2026 clxtch. All rights reserved."
LOG = logging.getLogger(APP)


def size_text(count: int) -> str:
    if count < 1024:
        return f"{count:,} B"
    scaled = count / 1024
    for unit in ("KiB", "MiB", "GiB"):
        if scaled < 1024:
            return f"{scaled:,.2f} {unit}"
        scaled /= 1024
    return f"{scaled:,.2f} TiB"

#!/usr/bin/env python3
"""Turn the plain wheel into the two Linux ones, each with its router inside.

    python -m build                      # dist/basic_i2p-<v>-py3-none-any.whl
    scripts/build_linux_i2pd.sh x86_64
    scripts/build_linux_i2pd.sh aarch64
    python scripts/build_wheels.py dist

The router put in is checked against `LINUX_SHA256` first, so that a wheel can hold
nothing but what the build script makes. Needs the `wheel` package.
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from basic_i2p.i2pd_checksums import LINUX_SHA256  # noqa: E402

#: The program is static, so any Linux of that machine will do: glibc or musl
TAGS = "manylinux_2_17_{0}.manylinux2014_{0}.musllinux_1_1_{0}"


def main(dist: Path) -> int:
    (plain,) = dist.glob("basic_i2p-*-py3-none-any.whl")
    for machine, expected in LINUX_SHA256.items():
        router = ROOT / "dist-i2pd" / f"linux-{machine}" / "i2pd"
        data = router.read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            print(f"{router} is not the build LINUX_SHA256 names")
            return 1
        with tempfile.TemporaryDirectory() as tmp:
            wheel = [sys.executable, "-m", "wheel"]
            subprocess.run([*wheel, "unpack", str(plain), "-d", tmp], check=True)  # noqa: S603
            (tree,) = Path(tmp).iterdir()
            inside = tree / "basic_i2p" / "bin" / f"linux-{machine}"
            inside.mkdir(parents=True)
            (inside / "i2pd").write_bytes(data)
            (inside / "i2pd").chmod(0o755)
            notices = (ROOT / "THIRD-PARTY-LICENSES.txt").read_bytes()
            (inside / "THIRD-PARTY-LICENSES.txt").write_bytes(notices)
            (info,) = tree.glob("*.dist-info")
            meta = (info / "WHEEL").read_text()
            tags = "".join(
                f"Tag: py3-none-{t}\n" for t in TAGS.format(machine).split(".")
            )
            (info / "WHEEL").write_text(meta.replace("Tag: py3-none-any\n", tags))
            subprocess.run([*wheel, "pack", str(tree), "-d", str(dist)], check=True)  # noqa: S603
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1] if len(sys.argv) > 1 else "dist")))

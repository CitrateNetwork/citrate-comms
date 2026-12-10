#!/usr/bin/env python3
"""Semantic RUSTSEC-2026-0620 check: build curve25519-dalek 4.x the way this
repo really builds and look at what came out.

check_dalek_backend.sh reads the repo's build files. This check reads the
build itself: it compiles every curve25519-dalek 4.x row of Cargo.lock with
the repo's own rust-toolchain.toml, .cargo config and the job's environment,
with one override: CARGO_PROFILE_RELEASE_LTO=false for this build only. The
workspace release profile uses fat LTO (#97), and an LTO rlib is LLVM bitcode
that objdump and nm cannot read; the backend and cfg(nightly) are decided when
curve25519-dalek itself compiles, before LTO, so the non-LTO rlib carries the
same backend code. It then fails when

1. the crate's build script reported cfg(nightly), or a backend other than
   serial, fiat or simd (cargo's build-script-executed message);
2. the compiled rlib carries AVX-512 IFMA code: a vpmadd52luq/vpmadd52huq
   instruction (objdump -d) or an ifma symbol (nm);
3. the check is blind: no build-script message or rlib for the 4.x row, no
   objdump/nm, not x86_64, or the control fails (the default build must show
   the AVX2 backend's symbols, so an empty scan means "absent", not "unread").

--self-test builds the same crate with RUSTC_BOOTSTRAP=1 and
RUSTFLAGS="--cfg nightly" added (the one path that compiles the 4.1.3
AVX-512 code on a stable rustc, shown by the citrate-core CI-health lane on
stable 1.98.1) in a separate target dir, and must detect it.

Same rule as citrate-core scripts/check-dalek-avx512.py; keep them in step.
Never run on the Mac (it calls cargo): CI or the build host only.

Usage: check_dalek_build.py [--self-test]
"""
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ADVISORY = "RUSTSEC-2026-0620"
IFMA_INSN = re.compile(r"\bvpmadd52[lh]uq\b")
OK_BACKENDS = {"serial", "fiat", "simd"}


def fail(msg: str) -> None:
    print(f"dalek build check: {msg} ({ADVISORY})", file=sys.stderr)
    sys.exit(1)


def four_x_versions() -> list[str]:
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text())
    vs = sorted({p["version"] for p in lock.get("package", []) if p.get("name") == "curve25519-dalek" and p["version"].startswith("4.")})
    if not vs:
        fail("no curve25519-dalek 4.x in Cargo.lock: the acceptance is stale, remove it and this check")
    return vs


def build(version: str, extra_env: dict[str, str], target_dir: Path | None) -> tuple[list[str], list[Path]]:
    """Build curve25519-dalek@version; return (build-script cfgs, rlib paths)."""
    env = dict(os.environ)
    env.update(extra_env)
    if target_dir is not None:
        env["CARGO_TARGET_DIR"] = str(target_dir)
    # The workspace release profile uses fat LTO (comms-member-daemon size budget), and with LTO on
    # cargo writes dependency rlibs as LLVM bitcode, which objdump and nm cannot read (the check then
    # fails closed as blind). The backend and cfg(nightly) are fixed when curve25519-dalek itself
    # compiles, before any LTO, so this build turns LTO off for itself only.
    env["CARGO_PROFILE_RELEASE_LTO"] = "false"
    cmd = ["cargo", "build", "--locked", "--release", "-p", f"curve25519-dalek@{version}", "--message-format=json"]
    out = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True)
    if out.returncode != 0:
        sys.stderr.write(out.stderr[-4000:])
        fail(f"cargo build of curve25519-dalek {version} failed")
    cfgs: list[str] | None = None
    rlibs: list[Path] = []
    want = f"curve25519-dalek@{version}"
    for line in out.stdout.splitlines():
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        pid = msg.get("package_id", "")
        if not pid.endswith(want):
            continue
        if msg.get("reason") == "build-script-executed":
            cfgs = list(msg.get("cfgs", []))
        elif msg.get("reason") == "compiler-artifact" and msg.get("target", {}).get("name") == "curve25519_dalek":
            rlibs += [Path(f) for f in msg.get("filenames", []) if f.endswith(".rlib")]
    if cfgs is None or not rlibs:
        fail(f"blind: no build-script message or rlib for curve25519-dalek {version}")
    return cfgs, rlibs


def inspect(cfgs: list[str], rlibs: list[Path]) -> list[str]:
    """Findings that mean the AVX-512 backend is in (empty list = clean)."""
    found = []
    if "nightly" in cfgs:
        found.append("build script set cfg(nightly)")
    backends = {m.group(1) for c in cfgs if (m := re.fullmatch(r'curve25519_dalek_backend="?([a-z0-9_]+)"?', c))}
    if not backends or not backends <= OK_BACKENDS:
        found.append(f"backend cfg {sorted(backends) or 'missing'} is not one of {sorted(OK_BACKENDS)}")
    for rlib in rlibs:
        dis = subprocess.run(["objdump", "-d", str(rlib)], capture_output=True, text=True)
        if dis.returncode != 0:
            fail(f"objdump could not read {rlib}")
        if IFMA_INSN.search(dis.stdout):
            found.append(f"{rlib.name}: AVX-512 IFMA instructions (vpmadd52*)")
        syms = subprocess.run(["nm", "-C", str(rlib)], capture_output=True, text=True)
        if syms.returncode != 0:
            fail(f"nm could not read {rlib}")
        if re.search(r"ifma", syms.stdout, re.IGNORECASE):
            found.append(f"{rlib.name}: ifma symbols")
        found.append(f"__control__ avx2={'yes' if re.search(r'avx2', syms.stdout) else 'no'}")
    return found


def main() -> None:
    self_test = sys.argv[1:] == ["--self-test"]
    if sys.argv[1:] not in ([], ["--self-test"]):
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    if platform.machine() not in ("x86_64", "AMD64"):
        fail(f"must run on x86_64 (AVX-512 is x86_64 only), not {platform.machine()}")
    for tool in ("cargo", "objdump", "nm"):
        if shutil.which(tool) is None:
            fail(f"{tool} not found")
    for v in four_x_versions():
        if self_test:
            cfgs, rlibs = build(v, {"RUSTC_BOOTSTRAP": "1", "RUSTFLAGS": (os.environ.get("RUSTFLAGS", "") + " --cfg nightly").strip()},
                                ROOT / "target" / "dalek-avx512-selftest")
            real = [f for f in inspect(cfgs, rlibs) if not f.startswith("__control__")]
            if not any("IFMA" in f or "ifma" in f for f in real):
                fail(f"self-test: a --cfg nightly + RUSTC_BOOTSTRAP build of {v} was not detected; the check is blind")
            print(f"check_dalek_build self-test OK ({v}: {'; '.join(real)})", file=sys.stderr)
            continue
        cfgs, rlibs = build(v, {}, None)
        findings = inspect(cfgs, rlibs)
        control = [f for f in findings if f.startswith("__control__")]
        real = [f for f in findings if not f.startswith("__control__")]
        if real:
            fail(f"curve25519-dalek {v} as this repo builds it: " + "; ".join(real))
        if not control or any(c.endswith("avx2=no") for c in control):
            fail(f"control failed: the default build of {v} shows no AVX2 backend symbols, so the scan may be blind")
        print(f"dalek build check: curve25519-dalek {v} builds with backend {cfgs}, no cfg(nightly), no AVX-512 IFMA code")


if __name__ == "__main__":
    main()

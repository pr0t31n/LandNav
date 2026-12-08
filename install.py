#!/usr/bin/env python3
"""LandNav installer — multi-platform (optimised for Raspberry Pi / Kali Linux ARM).

Installs system dependencies, Python packages, configures the systemd
boot service, and prepares the config file.

Usage:
    sudo python3 install.py            # Full install
    sudo python3 install.py --check    # Dry run — show what would be done
    sudo python3 install.py --skip-apt # Skip system packages
    sudo python3 install.py --skip-pip # Skip Python packages
    sudo python3 install.py --uninstall # Remove service and config
"""

import argparse
import gzip
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

TOOL_NAME = "LandNav"
VERSION = Path(__file__).resolve().parent.joinpath("VERSION").read_text().strip()
MIN_PYTHON = (3, 10)
INSTALL_DIR = Path("/opt/pr0t31n/LandNav")
SERVICE_NAME = "pr0t31n-landnav"

# ── ANSI Colours ────────────────────────────────────────────────

_C = {
    "R": "\033[0m", "B": "\033[1m", "G": "\033[32m",
    "Y": "\033[33m", "RD": "\033[31m", "C": "\033[36m",
}

# ── GitHub download fallbacks (shared/pr0t31n_netfallback.py) ────────────────
# raw.githubusercontent.com and the release-asset CDN go down (or trickle at
# ~15 KB/s) independently of github.com.  _gh_preflight() checks them once at
# startup; _gh_fetch() routes a download through local clones, jsDelivr, the
# GitHub contents API and configured mirrors when they are down.  Degrades to
# plain urllib if the Shared repo is not installed.
def _netfb():
    for _d in (str(Path(__file__).resolve().parent.parent / "shared"),
               "/opt/pr0t31n/shared"):
        if os.path.isdir(_d) and _d not in sys.path:
            sys.path.insert(0, _d)
    try:
        import pr0t31n_netfallback
        return pr0t31n_netfallback
    except Exception:
        return None


def _gh_preflight() -> None:
    _nf = _netfb()
    if _nf is not None:
        _nf.preflight()


def _gh_fetch(url: str, dest, timeout: int = 120) -> bool:
    """Download *url* to *dest* with GitHub fallbacks.  True on success."""
    _nf = _netfb()
    if _nf is not None:
        return _nf.fetch(url, str(dest), timeout=timeout)
    try:
        import urllib.request as _ur
        with _ur.urlopen(url, timeout=timeout) as _r, open(str(dest), "wb") as _f:
            shutil.copyfileobj(_r, _f)
        return True
    except Exception:
        return False


def _p(tag, colour, msg):
    print(f"  {colour}[{tag}]{_C['R']} {msg}")

def info(msg):    _p("+", _C["G"], msg)
def warn(msg):    _p("!", _C["Y"], msg)
def note(msg):    _p("i", _C["Y"], msg)
def error(msg):   _p("-", _C["RD"], msg)
def step(msg):    _p("*", _C["C"], msg)
def phase(msg):   print(f"\n{_C['B']}{'═' * 60}\n  {msg}\n{'═' * 60}{_C['R']}")

def _run(cmd, check=True, dry_run=False):
    display = " ".join(cmd) if isinstance(cmd, list) else cmd
    step(f"→ {display}")
    if dry_run:
        return None
    return subprocess.run(cmd, shell=isinstance(cmd, str), check=check)

def _has(binary):
    return shutil.which(binary) is not None



    return shutil.which(binary) is not None


def _brew_safe(args):
    """Run brew with args, delegating to SUDO_USER when running as root."""
    brew_path = shutil.which("brew")
    if not brew_path:
        for p in ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"]:
            if os.path.isfile(p):
                brew_path = p
                break
    if not brew_path:
        print("  [!] brew not found — skipping")
        return
    cmd = [brew_path] + args
    if os.geteuid() == 0:
        user = os.environ.get("SUDO_USER", "").strip()
        if not user or user == "root":
            try:
                r = subprocess.run(["logname"], capture_output=True, text=True, timeout=3)
                user = r.stdout.strip() if r.returncode == 0 else ""
            except Exception:
                user = ""
        if not user or user == "root":
            print(f"  [!] Running as root with no real user — skipping: brew {' '.join(args)}")
            return
        cmd = ["sudo", "-u", user, "-H"] + cmd
    print(f"  → {' '.join(cmd)}")
    subprocess.run(cmd, check=False)




def _dpkg_installed(pkg):
    try:
        r = subprocess.run(["dpkg", "-s", pkg],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return r.returncode == 0
    except FileNotFoundError:
        return False


def _rpm_installed(pkg):
    try:
        return subprocess.run(
            ["rpm", "-q", pkg],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        ).returncode == 0
    except FileNotFoundError:
        return False


def _pip_installed(pkg_spec):
    import importlib.util
    name = pkg_spec.split(">=")[0].split("==")[0].split("[")[0].split("<")[0].strip()
    _IMPORT_MAP = {
        "pyyaml": "yaml", "python3-scapy": "scapy",
    }
    mod = _IMPORT_MAP.get(name, name.replace("-", "_"))
    return importlib.util.find_spec(mod) is not None


def _brew_installed_set():
    brew_path = shutil.which("brew")
    if not brew_path:
        for p in ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"]:
            if os.path.isfile(p):
                brew_path = p
                break
    if not brew_path:
        return set()
    cmd = [brew_path, "list", "--formula", "-1"]
    if os.geteuid() == 0:
        user = os.environ.get("SUDO_USER", "").strip()
        if not user or user == "root":
            return set()
        cmd = ["sudo", "-u", user, "-H"] + cmd
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, check=True)
        return set(r.stdout.strip().splitlines())
    except (subprocess.CalledProcessError, FileNotFoundError):
        return set()


# ── OS Detection ────────────────────────────────────────────────

def detect_os():
    s = platform.system().lower()
    if s == "darwin":
        return "macos"
    if s != "linux":
        return s
    try:
        osrel = Path("/etc/os-release").read_text().lower()
        if "kali" in osrel:
            return "kali"
        if "raspbian" in osrel or "raspberry" in osrel:
            return "raspbian"
        if "ubuntu" in osrel or "debian" in osrel:
            return "debian"
    except FileNotFoundError:
        pass
    return "linux"

# ── Kali Detection (fine-grained) ─────────────────────────────

def _read_os_release() -> dict:
    d = {}
    try:
        with open("/etc/os-release") as f:
            for line in f:
                line = line.strip()
                if "=" not in line: continue
                k, _, v = line.partition("=")
                d[k.lower()] = v.strip('"').strip("'")
    except FileNotFoundError:
        pass
    return d

_OS_RELEASE = _read_os_release()

def is_kali() -> bool:
    return "kali" in _OS_RELEASE.get("id", "").lower()

# ── Networking Backend Detection ────────────────────────────────

def detect_net_backend():
    """Detect what manages networking on this system."""
    if _has("nmcli"):
        try:
            r = subprocess.run(["nmcli", "-t", "-f", "RUNNING", "general"],
                             capture_output=True, text=True, check=False, timeout=5)
            if "running" in r.stdout.lower():
                return "networkmanager"
        except Exception:
            pass
    if _has("netplan") and any(Path("/etc/netplan").glob("*.yaml")):
        return "netplan"
    if Path("/etc/network/interfaces").exists():
        return "interfaces"
    return "unknown"

# ── Phase: System Packages ──────────────────────────────────────

# Required system packages (all distros)
APT_PACKAGES = [
    "bridge-utils",     # brctl (bridge management)
    "ebtables",         # Layer 2 MAC rewriting
    "tcpdump",          # Packet capture
    "arping",           # ARP probing
    "iodine",           # DNS tunneling
    "iproute2",         # ip command suite
    "nmap",             # Network scanning (used by discovery)
    "dnsutils",         # nslookup, dig
    "net-tools",        # ifconfig, route (legacy compat)
    "curl",             # HTTP testing
    "python3-pip",      # pip
    "python3-scapy",    # scapy (prefer system package on Pi)
]

# Kali-only packages (not in standard Debian/Ubuntu repos)
APT_PACKAGES_KALI = [
    "responder",        # LLMNR/NBT-NS/WPAD analyzer (Kali repo only)
]

BREW_PACKAGES = [
    "iproute2mac",      # ip command on macOS (limited)
    "nmap",
    "iodine",
]

_apt_updated = False

def apt_install_optional(packages):
    global _apt_updated
    if not _apt_updated:
        info("Running apt-get update ...")
        _run(["apt-get", "update", "-y"])
        _apt_updated = True
    for pkg in packages:
        if _dpkg_installed(pkg):
            info(f"  ✓ {pkg} already installed")
            continue
        r = subprocess.run(["apt-get", "install", "-y", pkg],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if r.returncode == 0:
            info(f"  ✓ {pkg} installed")
        else:
            warn(f"  {pkg} not available — skipping (install manually if needed)")

def install_system_deps(os_name, dry_run=False):
    global _apt_updated
    phase("Phase 1: System Packages")

    if os_name in ("kali", "raspbian", "debian"):
        if not _has("apt-get"):
            error("apt-get not found")
            return
        _run(["apt-get", "update", "-qq"], dry_run=dry_run, check=False)
        if not dry_run:
            _apt_updated = True
        _needed = [p for p in APT_PACKAGES if not _dpkg_installed(p)]
        _skip = len(APT_PACKAGES) - len(_needed)
        if _skip:
            info(f"  {_skip} APT package(s) already installed")
        if _needed:
            _run(["apt-get", "install", "-y", "--no-install-recommends"] + _needed,
                 dry_run=dry_run, check=False)

        # Kali-only packages (responder etc.)
        if not dry_run:
            if is_kali():
                apt_install_optional(APT_PACKAGES_KALI)
            else:
                warn("responder is only available in Kali repos.")
                note("On other distros, install from: https://github.com/lgandx/Responder")

    elif os_name == "macos":
        if not _has("brew"):
            note("Homebrew not found — install from https://brew.sh")
            return
        installed = _brew_installed_set()
        for pkg in BREW_PACKAGES:
            if pkg in installed:
                info(f"✓ {pkg} already installed")
                continue
            _brew_safe(["install", pkg]) if not dry_run else print(f"  [dry-run] brew install {pkg}")
        warn("macOS: bridge/ebtables/arping/responder not available — "
             "LandNav bridge mode and Responder require Linux")

    else:
        warn(f"Unknown OS '{os_name}' — install these manually: "
             f"{', '.join(APT_PACKAGES)}")

# ── Phase: Python Packages ──────────────────────────────────────

def install_pip_deps(dry_run=False):
    phase("Phase 2: Python Packages")

    req_file = INSTALL_DIR / "requirements.txt"
    if not req_file.exists():
        req_file = Path(__file__).resolve().parent / "requirements.txt"

    if not req_file.exists():
        note("requirements.txt not found — skipping pip install")
        return

    missing = []
    for line in req_file.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if _pip_installed(line):
            info(f"✓ {line} already installed")
        else:
            missing.append(line)
    if not missing:
        info("All Python packages already installed")
        return

    _run([sys.executable, "-m", "pip", "install",
          "--break-system-packages"] + missing,
         dry_run=dry_run, check=False)

# ── Phase: Chisel Binary ───────────────────────────────────────

# Map platform.machine() output to chisel release architecture names
_ARCH_MAP = {
    "aarch64":  "arm64",
    "arm64":    "arm64",
    "x86_64":   "amd64",
    "amd64":    "amd64",
    "armv7l":   "armv7",
    "armv6l":   "armv6",
}

# Chisel release version to install — pin to a known-good version
CHISEL_VERSION = "1.10.1"

def install_chisel(dry_run=False):
    """Download the chisel binary from GitHub releases.

    Architecture-aware: detects arm64 (Pi 4/5), amd64 (x86 servers),
    armv7/v6 (older Pis).  Idempotent — skips if chisel is already in
    PATH at the correct version.
    """
    phase("Phase 2b: Chisel Binary")

    if _has("chisel"):
        # Check version
        try:
            r = subprocess.run(["chisel", "--version"], capture_output=True,
                               text=True, check=False, timeout=5)
            ver = r.stdout.strip() + r.stderr.strip()
            if CHISEL_VERSION in ver:
                info(f"chisel {CHISEL_VERSION} already installed ✓")
                return
            else:
                info(f"chisel found but version mismatch ({ver.strip()}) — upgrading")
        except Exception:
            info("chisel found but version check failed — upgrading")

    machine = platform.machine()
    arch = _ARCH_MAP.get(machine)
    if not arch:
        warn(f"Unknown architecture '{machine}' — cannot download chisel")
        note("Install manually: go install github.com/jpillora/chisel@latest")
        warn("  Or download from https://github.com/jpillora/chisel/releases")
        return

    sysname = platform.system().lower()
    if sysname == "darwin":
        os_name = "darwin"
    else:
        os_name = "linux"

    filename = f"chisel_{CHISEL_VERSION}_{os_name}_{arch}.gz"
    url = (f"https://github.com/jpillora/chisel/releases/download/"
           f"v{CHISEL_VERSION}/{filename}")

    dest = Path("/usr/local/bin/chisel")

    if dry_run:
        step(f"Would download {url}")
        step(f"Would install to {dest}")
        return

    info(f"Downloading chisel {CHISEL_VERSION} for {os_name}/{arch}")
    step(f"→ {url}")

    try:
        with tempfile.NamedTemporaryFile(suffix=".gz", delete=False) as tmp:
            tmp_path = Path(tmp.name)

        # Release assets live on *.githubusercontent.com — _gh_fetch retries
        # slow/dead CDN connections and tries configured mirrors.
        if not _gh_fetch(url, tmp_path):
            raise RuntimeError("release download failed from all sources")

        # Decompress .gz → binary
        with gzip.open(tmp_path, "rb") as gz_in:
            dest.write_bytes(gz_in.read())

        dest.chmod(0o755)
        tmp_path.unlink(missing_ok=True)

        # Verify
        r = subprocess.run([str(dest), "--version"], capture_output=True,
                           text=True, check=False, timeout=5)
        ver = (r.stdout.strip() + r.stderr.strip()).strip()
        info(f"chisel installed: {dest} ({ver})")

    except Exception as e:
        # Clean up partial download
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        warn(f"Failed to download chisel release: {e}")
        # Fallback that avoids githubusercontent.com: build via proxy.golang.org
        go = shutil.which("go") or ("/usr/local/go/bin/go"
                                    if Path("/usr/local/go/bin/go").exists() else None)
        if go:
            info(f"Trying go install github.com/jpillora/chisel@v{CHISEL_VERSION} …")
            env = {**os.environ, "GOBIN": str(dest.parent)}
            r = subprocess.run([go, "install", f"github.com/jpillora/chisel@v{CHISEL_VERSION}"],
                               env=env, check=False, timeout=900)
            if r.returncode == 0 and dest.exists():
                info(f"chisel installed via go install: {dest}")
                return
        error("Failed to install chisel")
        note("Install manually: go install github.com/jpillora/chisel@latest")
        warn("  Or download from https://github.com/jpillora/chisel/releases")

# ── Phase: SSH Tunnel Keys ─────────────────────────────────────

def setup_ssh_keys(dry_run=False):
    """Generate the SSH tunnel keypair if it doesn't exist."""
    phase("Phase 2c: SSH Tunnel Keys")

    keys_dir = INSTALL_DIR / "keys"
    key_path = keys_dir / "tunnel_key"

    if key_path.exists():
        info(f"SSH tunnel key already exists: {key_path}")
        if not dry_run:
            key_path.chmod(0o600)
        return

    if dry_run:
        step(f"Would generate ed25519 keypair at {key_path}")
        return

    keys_dir.mkdir(parents=True, exist_ok=True)
    info("Generating SSH tunnel keypair (ed25519)...")

    hostname = platform.node() or "landnav"
    _run(["ssh-keygen", "-t", "ed25519", "-f", str(key_path),
          "-N", "", "-C", f"landnav-tunnel@{hostname}"])
    key_path.chmod(0o600)
    info(f"Generated: {key_path} + {key_path}.pub")
    warn("Copy keys/ directory to the appliance")
    warn("Add the public key to the C2 server's authorized_keys:")
    warn(f"  cat {key_path}.pub >> ~/.ssh/authorized_keys")

# ── Phase: NetworkManager Exclusion ─────────────────────────────

def configure_nm_exclusion(os_name, net_backend, dry_run=False):
    """Tell NetworkManager to leave ethernet interfaces alone.

    LandNav manages its own interfaces.  If NM is running, we need
    to either unmanage the interfaces or stop NM entirely.
    """
    phase("Phase 3: Networking Backend Configuration")

    info(f"Detected networking backend: {net_backend}")

    if net_backend != "networkmanager":
        info("Not NetworkManager — no exclusion needed")
        return

    nm_conf = Path("/etc/NetworkManager/conf.d/landnav-unmanage.conf")
    content = """\
# LandNav — prevent NetworkManager from managing ethernet interfaces.
# LandNav creates its own bridge and manages IP configuration.
# Remove this file and restart NM to restore normal behaviour.
[keyfile]
unmanaged-devices=interface-name:eth*;interface-name:enx*;interface-name:usb*;interface-name:br0
"""

    if dry_run:
        step(f"Would write {nm_conf}")
        return

    info(f"Writing NM exclusion: {nm_conf}")
    nm_conf.parent.mkdir(parents=True, exist_ok=True)
    nm_conf.write_text(content)

    # Restart NM to pick up the change
    _run(["systemctl", "restart", "NetworkManager"], check=False)
    info("NetworkManager restarted with LandNav exclusions")

# ── Phase: systemd Service ──────────────────────────────────────

def _find_unit(name):
    """Locate a systemd unit file in the repo (systemd/ subdir or repo root)."""
    for base in (INSTALL_DIR, Path(__file__).resolve().parent):
        for sub in (base / "systemd" / name, base / name):
            if sub.exists():
                return sub
    return None

def install_service(dry_run=False):
    phase("Phase 4: systemd Service + Watchdog")

    if not _has("systemctl"):
        warn("systemd not found — cannot install boot service")
        warn("You'll need to start LandNav manually: python3 landnav.py")
        return

    units = [
        ("pr0t31n-landnav.service",            True),
        ("pr0t31n-landnav-watchdog.service",   False),
        ("pr0t31n-landnav-watchdog.timer",     False),
    ]

    if dry_run:
        for name, _ in units:
            step(f"Would install /etc/systemd/system/{name}")
        step("Would enable and start pr0t31n-landnav.service + pr0t31n-landnav-watchdog.timer")
        return

    installed = []
    for name, _ in units:
        src = _find_unit(name)
        if not src:
            error(f"Unit file not found: {name}")
            continue
        dst = Path(f"/etc/systemd/system/{name}")
        info(f"Installing: {dst}")
        shutil.copy2(src, dst)
        dst.chmod(0o644)
        installed.append(name)

    if not installed:
        error("No unit files installed — cannot continue")
        return

    _run(["systemctl", "daemon-reload"])
    _run(["systemctl", "enable", "--now", SERVICE_NAME])
    _run(["systemctl", "enable", "--now", "pr0t31n-landnav-watchdog.timer"])
    info("pr0t31n-landnav.service enabled and started")
    info("pr0t31n-landnav-watchdog.timer enabled and started (checks every 2 minutes)")
    info("To check status: sudo systemctl status pr0t31n-landnav")
    info("To view logs: sudo journalctl -u pr0t31n-landnav -f")

# ── Phase: Config File ──────────────────────────────────────────

def setup_config(dry_run=False):
    phase("Phase 5: Configuration")

    config_file = INSTALL_DIR / "config.yaml"
    example_file = INSTALL_DIR / "config.yaml.example"

    if not example_file.exists():
        example_file = Path(__file__).resolve().parent / "config.yaml.example"

    if config_file.exists():
        info(f"Config already exists: {config_file}")
        info("Edit it before deploying: sudo nano config.yaml")
        return

    if dry_run:
        step(f"Would copy {example_file} → {config_file}")
        return

    if example_file.exists():
        shutil.copy2(example_file, config_file)
        config_file.chmod(0o600)  # Only root can read (contains C2 info)
        info(f"Config created: {config_file}")
        warn("IMPORTANT: Edit config.yaml before deploying!")
        warn("  At minimum, set the iodine password:")
        warn(f"  sudo nano {config_file}")
    else:
        warn(f"Example config not found: {example_file}")

# ── Phase: Directories and Permissions ──────────────────────────

def setup_directories(dry_run=False):
    phase("Phase 6: Directories and Permissions")

    dirs = [
        INSTALL_DIR / "logs",
        INSTALL_DIR / "logs" / "recon",
        INSTALL_DIR / "logs" / "recon" / "responder",
    ]

    for d in dirs:
        if dry_run:
            step(f"Would create {d}")
        else:
            d.mkdir(parents=True, exist_ok=True)
            info(f"Created: {d}")

    # Ensure landnav.py is executable
    main_py = INSTALL_DIR / "landnav.py"
    if main_py.exists() and not dry_run:
        main_py.chmod(0o755)

# ── Phase: Verification ────────────────────────────────────────

def verify_install():
    phase("Verification")

    checks = [
        ("python3",     _has("python3")),
        ("ip",          _has("ip")),
        ("brctl",       _has("brctl")),
        ("ebtables",    _has("ebtables")),
        ("tcpdump",     _has("tcpdump")),
        ("arping",      _has("arping")),
        ("iodine",      _has("iodine")),
        ("chisel",      _has("chisel")),
        ("ssh-keygen",  _has("ssh-keygen")),
        ("nmap",        _has("nmap")),
        ("responder",   _has("responder") or
                        Path("/usr/share/responder/Responder.py").exists()),
        ("scapy",       _check_import("scapy")),
        ("PyYAML",      _check_import("yaml")),
        ("netifaces",   _check_import("netifaces")),
        ("tunnel key",  (INSTALL_DIR / "keys" / "tunnel_key").exists()),
        ("config.yaml", (INSTALL_DIR / "config.yaml").exists()),
        ("systemd svc", Path(f"/etc/systemd/system/{SERVICE_NAME}.service").exists()),
        ("watchdog timer", Path("/etc/systemd/system/pr0t31n-landnav-watchdog.timer").exists()),
    ]

    all_ok = True
    for name, ok in checks:
        if ok:
            info(f"✓ {name}")
        else:
            warn(f"✗ {name}")
            all_ok = False

    return all_ok

def _check_import(module):
    try:
        __import__(module)
        return True
    except ImportError:
        return False

# ── Uninstall ───────────────────────────────────────────────────

def _is_system_managed_bridge(name):
    """Check if a bridge is managed by the system (not by LandNav)."""
    for cfg in ("/etc/network/interfaces",):
        try:
            if name in Path(cfg).read_text():
                return True
        except (FileNotFoundError, PermissionError):
            pass
    try:
        for f in Path("/etc/netplan").glob("*.yaml"):
            if name in f.read_text():
                return True
    except (FileNotFoundError, PermissionError):
        pass
    if _has("nmcli"):
        try:
            r = subprocess.run(["nmcli", "-t", "-f", "DEVICE,TYPE", "device"],
                              capture_output=True, text=True, check=False, timeout=5)
            for line in r.stdout.splitlines():
                if line.startswith(f"{name}:bridge"):
                    return True
        except Exception:
            pass
    return False

def _cleanup_landnav_bridges(dry_run=False):
    """Remove non-system bridges (br1-br255) that LandNav may have created."""
    sysfs = Path("/sys/class/net")
    cleaned = 0
    for i in range(1, 256):
        name = f"br{i}"
        bridge_dir = sysfs / name / "bridge"
        if not bridge_dir.is_dir():
            continue
        if _is_system_managed_bridge(name):
            continue
        brif = sysfs / name / "brif"
        members = list(brif.iterdir()) if brif.is_dir() else []
        member_names = [m.name for m in members]
        if dry_run:
            step(f"Would remove bridge {name} (members: {member_names})")
            cleaned += 1
            continue
        info(f"Removing bridge {name} (members: {member_names})")
        for m in member_names:
            _run(["ip", "link", "set", m, "nomaster"], check=False)
        _run(["ip", "link", "set", name, "down"], check=False)
        _run(["ip", "link", "del", name], check=False)
        cleaned += 1
    marker = Path("/var/run/landnav_bridge_managed")
    if marker.exists() and not dry_run:
        marker.unlink()
    if cleaned:
        info(f"Cleaned {cleaned} LandNav bridge(s)")
    else:
        info("No LandNav bridges found")

def uninstall(dry_run=False):
    phase("Uninstalling LandNav")

    unit_files = [
        Path(f"/etc/systemd/system/{SERVICE_NAME}.service"),
        Path("/etc/systemd/system/pr0t31n-landnav-watchdog.service"),
        Path("/etc/systemd/system/pr0t31n-landnav-watchdog.timer"),
    ]
    nm_conf = Path("/etc/NetworkManager/conf.d/landnav-unmanage.conf")

    if _has("systemctl"):
        _run(["systemctl", "stop", "pr0t31n-landnav-watchdog.timer"], check=False, dry_run=dry_run)
        _run(["systemctl", "disable", "pr0t31n-landnav-watchdog.timer"], check=False, dry_run=dry_run)
        _run(["systemctl", "stop", SERVICE_NAME], check=False, dry_run=dry_run)
        _run(["systemctl", "disable", SERVICE_NAME], check=False, dry_run=dry_run)

    for uf in unit_files:
        if uf.exists():
            if dry_run:
                step(f"Would remove {uf}")
            else:
                uf.unlink()
                info(f"Removed {uf}")

    _cleanup_landnav_bridges(dry_run=dry_run)

    if nm_conf.exists():
        if dry_run:
            step(f"Would remove {nm_conf}")
        else:
            nm_conf.unlink()
            info(f"Removed {nm_conf}")
            _run(["systemctl", "restart", "NetworkManager"], check=False)

    if _has("systemctl"):
        _run(["systemctl", "daemon-reload"], check=False, dry_run=dry_run)

    info("LandNav services removed. Files in /opt/pr0t31n/LandNav/ left intact.")
    info("To fully remove: sudo rm -rf /opt/pr0t31n/LandNav/")

# ── Main ────────────────────────────────────────────────────────

def _check_prereqs():
    """Verify required system tools are present before attempting install."""
    REQUIRED = [
        ("pip3", "pip3 — required for Python packages (apt: python3-pip)"),
        ("curl", "curl — required for downloading GeoIP databases"),
    ]
    missing = []
    for binary, desc in REQUIRED:
        if not shutil.which(binary):
            missing.append(f"  ✗ {binary}  ({desc})")
    if missing:
        print(f"\nERROR: Missing required prerequisites:\n")
        for m in missing:
            print(m)
        print(f"\nInstall them first, then re-run install.py.\n")
        sys.exit(1)


def main():
    _gh_preflight()
    if sys.version_info < MIN_PYTHON:
        error(f"Python {'.'.join(map(str, MIN_PYTHON))}+ required "
              f"(found {sys.version_info.major}.{sys.version_info.minor})")
        sys.exit(1)

    _check_prereqs()

    parser = argparse.ArgumentParser(
        description=f"{TOOL_NAME} v{VERSION} — Installer",
    )
    parser.add_argument("--check", action="store_true",
                        help="Dry run — show what would be done")
    parser.add_argument("--skip-apt", action="store_true",
                        help="Skip system package installation")
    parser.add_argument("--skip-pip", action="store_true",
                        help="Skip Python package installation")
    parser.add_argument("--uninstall", action="store_true",
                        help="Remove systemd service and NM config")
    parser.add_argument("--skip-go", action="store_true",
                        help="Skip chisel binary download")
    parser.add_argument("--skip-git", action="store_true",
                        help="(no-op) LandNav has no git tool dependencies")
    args = parser.parse_args()

    print(f"\n{_C['B']}{'═' * 60}")
    label = "Dry Run" if args.check else "Installation"
    print(f"  {TOOL_NAME} v{VERSION} — {label}")
    print(f"{'═' * 60}{_C['R']}")

    if args.uninstall:
        uninstall(dry_run=args.check)
        return

    if os.geteuid() != 0 and not args.check:
        error("This installer must be run as root: sudo python3 install.py")
        sys.exit(1)

    os_name = detect_os()
    net_backend = detect_net_backend()
    info(f"Platform: {os_name} ({platform.machine()})")
    info(f"Python: {sys.version.split()[0]}")
    info(f"Networking: {net_backend}")
    if not args.skip_apt:
        install_system_deps(os_name, dry_run=args.check)

    if not args.skip_pip:
        install_pip_deps(dry_run=args.check)

    if not args.skip_go:
        install_chisel(dry_run=args.check)
    configure_nm_exclusion(os_name, net_backend, dry_run=args.check)

    setup_directories(dry_run=args.check)
    setup_ssh_keys(dry_run=args.check)
    setup_config(dry_run=args.check)

    install_service(dry_run=args.check)

    if not args.check:
        all_ok = verify_install()
        print()
        if all_ok:
            info(f"{_C['B']}{TOOL_NAME} installed successfully.{_C['R']}")
        else:
            warn(f"{TOOL_NAME} installed with warnings — check above.")

        print(f"\n  Next steps:")
        print(f"    1. Edit config:   sudo nano {INSTALL_DIR}/config.yaml")
        print(f"    2. Set chisel auth, iodine password, and verify C2 host")
        print(f"    3. Copy keys/ directory to the appliance")
        print(f"    4. Test manually: sudo python3 {INSTALL_DIR}/landnav.py")
        print(f"    5. Deploy:        sudo systemctl start {SERVICE_NAME}")
        print(f"    6. Reboot test:   sudo reboot")
        print()

if __name__ == "__main__":
    main()

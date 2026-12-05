"""End-to-end checks of an Arete ONIE installer in QEMU, against Mellanox's
own ONIE.

    python3 -I verify/verify.py [installer.bin]

With no argument it uses the newest out/onie-installer-arete-*.bin. Runs go
in out/verify/runs/<time>/: one directory per scenario (serial.log,
qemu.log, its disk). The exit code is the number of failed checks.

The install runs once, on a qcow2 overlay of the golden ONIE disk, and
powers off. Every other scenario boots its own overlay of that installed
disk in its own VM, several at a time, so scenarios never see each
other's changes and a killed VM keeps its disk.

What QEMU can't provide, and what stands in for it:

- Mellanox's ONIE names the platform from the switch's I2C system EEPROM,
  which QEMU lacks, so it reports the generic x86_64-mlnx_x86-r0. At the ONIE
  prompt we stop discovery, write the SN2410's platform into
  /etc/machine.conf and restart discovery. Everything after that is ONIE's
  own discovery and install path.
- There is no Mellanox status LED, so arete-status fails to start.

A second install runs from the baseline installer named in
verify/baseline, a release whose GRUB is on switches in the field.
The cross-upgrade scenario upgrades that install to the installer under
test, so the new image boots under the old GRUB and grub.cfg.
"""

import base64
import concurrent.futures
import hashlib
import io
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vm import Vm, Timeout  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Resolved, so the serial socket paths stay under AF_UNIX's 108 bytes.
OUT = os.path.realpath(os.path.join(REPO, "out"))
VERIFY_OUT = os.path.join(OUT, "verify")

ONIE_ISO_URL = "http://switchdev.mellanox.com/onie/onie-recovery-x86_64-mlnx_x86-r0.iso"
ONIE_ISO_SHA256 = "b0dfeecaed628bdbae611f04b99cb282eea3fb4339b0cddffd76f175d612855d"
ONIE_ISO = os.path.join(OUT, "onie", "mellanox", "onie-recovery-x86_64-mlnx_x86-r0.iso")
ONIE_DISK = os.path.join(VERIFY_OUT, "onie-golden.raw")
BASELINE_FILE = os.path.join(REPO, "verify", "baseline")
BASELINE_DIR = os.path.join(OUT, "baseline")
DISK_SIZE = 16 << 30

SN2410_PLATFORM = "x86_64-mlnx_msn2410-r0"
SN2410_MACHINE = "mlnx_msn2410"

CONFIG_HOSTNAME = "verify-01"
ROOT_PASSWORD = "arete"
EXPECTED_FAILED_SERVICES = {"arete-status"}


class Results:
    def __init__(self):
        self.failed = []
        self.lock = threading.Lock()

    def check(self, name, ok, detail=""):
        with self.lock:
            print(f"{'PASS' if ok else 'FAIL'}  {name}{'  — ' + detail if detail and not ok else ''}",
                  flush=True)
            if not ok:
                self.failed.append(name)
        return ok


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def fetch(url, path, digest):
    """Download url to path. Raises ValueError, and writes no path, if its sha256 is not digest."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    partial = path + ".partial"
    print(f"fetching {url}", flush=True)
    urllib.request.urlretrieve(url, partial)
    actual = sha256(partial)
    if actual != digest:
        os.unlink(partial)
        raise ValueError(f"{url} sha256 is {actual}, expected {digest}")
    os.rename(partial, path)


def fetch_onie_iso():
    if os.path.exists(ONIE_ISO) and sha256(ONIE_ISO) == ONIE_ISO_SHA256:
        return
    try:
        fetch(ONIE_ISO_URL, ONIE_ISO, ONIE_ISO_SHA256)
    except ValueError as error:
        sys.exit(str(error))


def make_onie_disk():
    """Embed ONIE from the recovery ISO onto a blank SATA disk, once per ISO."""
    stamp = ONIE_DISK + ".iso-sha256"
    if os.path.exists(ONIE_DISK) and os.path.exists(stamp) \
            and open(stamp).read().strip() == ONIE_ISO_SHA256:
        return
    print("embedding ONIE onto a blank disk", flush=True)
    run_dir = os.path.join(VERIFY_OUT, "onie-embed")
    partial = ONIE_DISK + ".partial"
    with open(partial, "wb") as f:
        f.truncate(DISK_SIZE)
    vm = Vm(run_dir, partial, cdrom=ONIE_ISO)
    vm.start()
    try:
        vm.expect(r"ONIE: Embed ONIE", 60)
        time.sleep(0.5)
        vm.send("\x1b[B")  # down to "ONIE: Embed ONIE"
        time.sleep(0.5)
        vm.send("\r")
        vm.expect(r"ONIE: Embedding ONIE", 30)
        # Stop only once the kernel restarts: ONIE is still writing and
        # unmounting ONIE-BOOT after it prints "Rebooting".
        vm.expect(r"reboot: Restarting system", 600)
    finally:
        vm.stop()
    os.rename(partial, ONIE_DISK)
    with open(stamp, "w") as f:
        f.write(ONIE_ISO_SHA256 + "\n")


# Forwarded ports come from below Linux's ephemeral range (32768+), so
# the outgoing ssh and curl connections of parallel scenarios can't take
# one between free_port() and QEMU binding it, and none is handed out
# twice in a run.
_next_port = [20000 + os.getpid() % 1000 * 10]
_port_lock = threading.Lock()


def free_port():
    with _port_lock:
        while True:
            port = _next_port[0]
            _next_port[0] += 1
            with socket.socket() as s:
                try:
                    s.bind(("127.0.0.1", port))
                    return port
                except OSError:
                    continue


def make_usb(run_dir, installer, public_key, bad_installers=True):
    usb = os.path.join(run_dir, "usb")
    os.makedirs(usb)
    os.link(installer, os.path.join(usb, "onie-installer"))
    with open(os.path.join(usb, "arete-config.txt"), "w") as f:
        f.write(f"HOSTNAME={CONFIG_HOSTNAME}\n")
        f.write(f"SSH_AUTHORIZED_KEY={public_key}\n")
    if bad_installers:
        make_bad_installers(run_dir, usb, installer)
    return usb


def make_corrupt_usb(run_dir, installer):
    """A USB drive whose onie-installer has one byte of install.sh changed, as a bad copy would."""
    usb = os.path.join(run_dir, "usb-corrupt")
    os.makedirs(usb)
    data = bytearray(open(installer, "rb").read())
    at = payload_start(data) // 2
    data[at] = ord("#") if data[at] != ord("#") else ord(" ")
    open(os.path.join(usb, "onie-installer"), "wb").write(data)
    return usb


def image_trailer(data):
    """Return (offset of the arete-image line, the line, the signature text) of an installer's bytes."""
    at = data.rindex(b"\narete-image ") + 1
    line, _, signatures = bytes(data[at:]).decode().partition("\n")
    return at, line, signatures


def payload_start(data):
    """Return where an installer's tar payload starts: one header before the rootfs, right after install.sh."""
    _, line, _ = image_trailer(data)
    fields = dict(f.split("=", 1) for f in line.split()[1:])
    return int(fields["rootfs"].split(":")[0]) - 512


def make_bad_installers(run_dir, usb, installer):
    """Put copies of the installer on the USB drive that arete-upgrade must refuse.

    tampered.bin has one byte of its rootfs flipped, script-tampered.bin a
    changed install.sh. other-key.bin carries a valid signature from a key
    no switch trusts instead of the release key's. bad-sig.bin has the
    release key's signature changed. truncated.bin stops in the middle of
    the rootfs.
    """
    data = bytearray(open(installer, "rb").read())
    at, line, signatures = image_trailer(data)
    fields = dict(f.split("=", 1) for f in line.split()[1:])
    offset, size = map(int, fields["rootfs"].split(":"))
    tampered = bytearray(data)
    tampered[offset + size // 2] ^= 1
    open(os.path.join(usb, "tampered.bin"), "wb").write(tampered)

    start = payload_start(data)
    script = data[:start].replace(b"Arete NOS Installer", b"Arete NOS Tampered!", 1)
    assert script != data[:start]
    open(os.path.join(usb, "script-tampered.bin"), "wb").write(script + data[start:])

    key = os.path.join(run_dir, "other-key.pem")
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", key], check=True,
                   capture_output=True)
    der = subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"],
                         check=True, capture_output=True).stdout
    line_path = os.path.join(run_dir, "image-line")
    open(line_path, "w").write(line)
    signature = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", line_path],
                               check=True, capture_output=True).stdout
    other_line = f"{hashlib.sha256(der).hexdigest()[:16]} {base64.b64encode(signature).decode()}\n"
    open(os.path.join(usb, "other-key.bin"), "wb").write(bytes(data[:at]) + f"{line}\n{other_line}".encode())

    key_id, _, sig = signatures.strip().partition(" ")
    changed = ("A" if sig[10] != "A" else "B")
    bad_line = f"{key_id} {sig[:10]}{changed}{sig[11:]}\n"
    open(os.path.join(usb, "bad-sig.bin"), "wb").write(bytes(data[:at]) + f"{line}\n{bad_line}".encode())

    open(os.path.join(usb, "truncated.bin"), "wb").write(data[:offset + size // 2])


def make_ssh_key(run_dir):
    key = os.path.join(run_dir, "id_ed25519")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "arete-verify",
                    "-f", key], check=True)
    return key, open(key + ".pub").read().strip()


def serial_login(vm):
    vm.send("\r")
    vm.expect(r"login: ", 30)
    vm.send("root\r")
    vm.expect(r"Password: ", 30)
    vm.send(ROOT_PASSWORD + "\r")
    vm.expect(r"# ", 30)


def serial_run(vm, command, timeout=30):
    """Run a shell command on the serial console and return its output."""
    # The markers are printed in two halves, so the echoed command line
    # never contains them whole, however the shell wraps or redraws it.
    tag = time.monotonic_ns()
    vm.send(f"printf '%s%s\\n' __BEG IN_{tag}__; {command}; printf '%s%s\\n' __EN D_{tag}__\r")
    return vm.expect(rf"(?s)__BEGIN_{tag}__\n(.*?)__END_{tag}__", timeout).group(1).strip()


def build_id_of(installer):
    name = os.path.basename(installer)
    prefix = "onie-installer-arete-x86_64-"
    return name[len(prefix):-len(".bin")] if name.startswith(prefix) else None


# The ext4 features every Arete partition gets, whichever mkfs made it.
# GRUB is installed once and never upgraded, so a slot formatted by a
# later image must not use a feature that GRUB cannot read.
EXT4_FEATURES = {"has_journal", "ext_attr", "resize_inode", "dir_index", "filetype", "extent",
                 "64bit", "flex_bg", "sparse_super", "large_file", "huge_file", "uninit_bg",
                 "dir_nlink", "extra_isize"}

# The Arete partitions on the ONIE disk and their sizes in MiB.
LAYOUT = {"ARETE-BOOT": 128, "ARETE-A": 3072, "ARETE-B": 3072, "ARETE-CONFIG": 2048}
PARTITION = {"ARETE-BOOT": 3, "ARETE-A": 4, "ARETE-B": 5, "ARETE-CONFIG": 6}


def dev(name):
    """A shell expression for an Arete partition's device, found from ARETE-BOOT (partition 3).

    Slot B has no label until it holds a whole image, so slots are
    addressed by partition number.
    """
    return f"$(findfs LABEL=ARETE-BOOT | sed 's/3$/{PARTITION[name]}/')"


# The installer payload's members, in order.
PAYLOAD_MEMBERS = ["arete-rootfs.tar.gz", "grub.cfg"]


def payload_members(installer):
    """Return [(name, bytes)] for the members of the installer's tar payload, in order."""
    data = open(installer, "rb").read()
    payload = data[payload_start(data):]
    with tarfile.open(fileobj=io.BytesIO(payload)) as tar:
        return [(m.name, tar.extractfile(m).read() if m.isfile() else None) for m in tar]


def check_payload(installer, results):
    """Check the payload and the signed arete-image line, without a VM."""
    check = lambda name, ok, detail="": results.check(f"payload: {name}", ok, detail)  # noqa: E731
    members = payload_members(installer)
    names = [name for name, _ in members]
    check("members are exactly the expected files, in order", names == PAYLOAD_MEMBERS, " ".join(names))
    content = dict(members)
    data = open(installer, "rb").read()
    at, line, signatures = image_trailer(data)
    fields = dict(f.split("=", 1) for f in line.split()[1:])
    check("arete-image format 1, arete, x86_64",
          (fields.get("format"), fields.get("product"), fields.get("arch")) == ("1", "arete", "x86_64"), line)
    check("arete-image build id matches the file name", fields.get("build") == build_id_of(installer), line)
    check("arete-image sha256 covers every byte before the line",
          fields.get("sha256") == hashlib.sha256(data[:at]).hexdigest(), line)
    offset, size = map(int, fields.get("rootfs", "0:0").split(":"))
    check("arete-image rootfs offset holds the rootfs member",
          data[offset:offset + size] == content.get("arete-rootfs.tar.gz"), fields.get("rootfs", ""))
    verified = []
    for sig_line in filter(None, signatures.split("\n")):
        key_id, _, signature = sig_line.partition(" ")
        pub = os.path.join(REPO, "keys", f"release-{key_id}.pub")
        if not os.path.exists(pub):
            continue
        sig_path = os.path.join(VERIFY_OUT, "image-line.sig")
        line_path = os.path.join(VERIFY_OUT, "image-line")
        open(sig_path, "wb").write(base64.b64decode(signature))
        open(line_path, "w").write(line)
        done = subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pub,
                               "-in", line_path, "-sigfile", sig_path], capture_output=True, text=True)
        if done.returncode == 0:
            verified.append(key_id)
    check("the arete-image line is signed by a key in keys/", bool(verified), signatures)


def rootfs_files(installer):
    """Return {path: md5} for the regular files in the installer's rootfs."""
    rootfs = dict(payload_members(installer))["arete-rootfs.tar.gz"]
    files = {}
    with tarfile.open(fileobj=io.BytesIO(rootfs), mode="r:gz") as tar:
        for m in tar:
            name = "./" + m.name.removeprefix("./")
            if m.isfile() or m.islnk():
                files[name] = hashlib.md5(tar.extractfile(m).read()).hexdigest()
    return files


def grub_version(installer):
    """Return the version of the grub package in the installer's rootfs, e.g. 2.14."""
    rootfs = dict(payload_members(installer))["arete-rootfs.tar.gz"]
    with tarfile.open(fileobj=io.BytesIO(rootfs), mode="r:gz") as tar:
        packages = tar.extractfile("./etc/arete-packages").read().decode()
    found = re.search(r"^grub-([0-9.]+)-r[0-9]+$", packages, re.M)
    return found.group(1) if found else None


def overlay(path, backing):
    """Create a qcow2 disk at path that reads through to backing."""
    backing_format = "qcow2" if backing.endswith(".qcow2") else "raw"
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-b", backing, "-F", backing_format, path],
                   check=True)


class Run:
    """What the scenarios on one installed disk share.

    A baseline Run (upgrade_to set) gets no bad or corrupt installers,
    and its USB drive also carries upgrade_to as cross.bin.
    """

    def __init__(self, installer, results, run_dir=None, upgrade_to=None):
        self.installer = installer
        self.results = results
        if run_dir:
            self.dir = run_dir
            os.makedirs(self.dir)
        else:
            name = os.path.join(VERIFY_OUT, "runs", time.strftime("%Y%m%d-%H%M%S"))
            self.dir, n = name, 1
            while True:
                try:
                    os.makedirs(self.dir)
                    break
                except FileExistsError:
                    n += 1
                    self.dir = f"{name}-{n}"

        self.key, public_key = make_ssh_key(self.dir)
        self.usb = make_usb(self.dir, installer, public_key, bad_installers=not upgrade_to)
        self.corrupt_usb = None
        if upgrade_to:
            os.link(upgrade_to, os.path.join(self.usb, "cross.bin"))
        else:
            self.corrupt_usb = make_corrupt_usb(self.dir, installer)
        # The GRUB the installer puts in the MBR, which every later boot runs.
        self.grub = grub_version(installer)
        # Filled in by the install scenario.
        self.installed_disk = None
        self.host_key = None
        self.cert = None


class Session:
    """One QEMU machine, on its own qcow2 overlay of `backing`.

    Disk writes last across guest reboots and QEMU restarts; the backing
    disk is never changed.
    """

    def __init__(self, run, phase, backing, usb=None):
        self.run = run
        self.installer = run.installer
        self.results = run.results
        self.key = run.key
        self.phase = phase
        self.run_dir = os.path.join(run.dir, phase)
        os.makedirs(self.run_dir)
        self.disk = os.path.join(self.run_dir, "disk.qcow2")
        overlay(self.disk, backing)
        self.ssh_port, self.https_port = free_port(), free_port()
        # A second, empty disk enumerates first (sda), so the installer
        # has to find the ONIE disk rather than take the first one.
        blank = os.path.join(self.run_dir, "blank.raw")
        with open(blank, "wb") as f:
            f.truncate(4 << 30)
        self.vm = Vm(self.run_dir, self.disk, usb_dir=usb or run.usb, blank_disk=blank, memory_mb=1024,
                     forwards={22: self.ssh_port, 443: self.https_port})

    def check(self, name, ok, detail=""):
        return self.results.check(f"{self.phase}: {name}", ok, detail)

    def onie_install(self, from_usb=True):
        """Let ONIE discover and run the installer, as on the switch."""
        vm = self.vm
        vm.expect(r"Please press Enter to activate this console", 180)
        time.sleep(1)
        vm.send("\r")
        time.sleep(1)
        vm.send("onie-discovery-stop; sed -i"
                f" -e 's/^onie_platform=.*/onie_platform={SN2410_PLATFORM}/'"
                f" -e 's/^onie_machine=.*/onie_machine={SN2410_MACHINE}/'"
                " /etc/machine.conf; onie-discovery-start\r")
        vm.expect(r"Arete NOS Installer", 300)
        platform = vm.expect(r"Platform: +(\S+)\n", 30).group(1)
        self.check("installer sees the SN2410 platform", platform == SN2410_PLATFORM, platform)
        config = vm.expect(r"(Found: \S*arete-config\.txt|No USB config found)", 120).group(1)
        if from_usb:
            self.check("installer finds arete-config.txt on the USB drive",
                       config.startswith("Found:"), config)
        vm.expect(r"Arete NOS installation complete", 600)
        self.check("installer completes", True)

    def boot_checks(self, slot="a", trial="0", areted=True, image=None):
        """Check a boot from the GRUB menu to a working system on slot, and log in.

        image is the installer whose image should be running; it defaults
        to the run's installer. With areted=False the daemon is expected
        down: its service may fail and HTTPS is not checked.
        """
        vm = self.vm
        image = image or self.installer
        menu = vm.expect(r"(?s)GNU GRUB(.*?)executed automatically", 180).group(1)
        self.check("GRUB menu lists Arete NOS and ONIE", "Arete NOS" in menu and "ONIE" in menu)
        hostname = vm.expect(r"(\S+) login: ", 240).group(1)
        self.check("boots to a login prompt on ttyS0", True)
        self.check("hostname comes from arete-config.txt", hostname == CONFIG_HOSTNAME, hostname)

        serial_login(vm)
        banner = re.search(r"version (\S+)", menu)
        grub_ok = banner is not None and banner.group(1) == self.run.grub
        grub_pkg = "" if grub_ok else self.shell(
            "sed -n 's/^grub-\\([0-9.]*\\)-r[0-9]*$/\\1/p' /etc/arete-packages")
        self.check("GRUB on serial is the installing image's GRUB", grub_ok,
                   f"banner {banner.group(1) if banner else None}, installed grub {self.run.grub},"
                   f" running image's grub {grub_pkg}")
        release = self.shell("cat /etc/arete-release")
        self.check("booted image has the expected build id",
                   f"ARETE_BUILD_ID={build_id_of(image)}" in release, release)
        install = self.shell("cat /mnt/config/arete-install")
        self.check("install recorded the platform on the config partition",
                   f"ARETE_PLATFORM={SN2410_PLATFORM}" in install, install)
        label = f"ARETE-{slot.upper()}"
        cmdline = self.shell("cat /proc/cmdline").split()
        self.check(f"booted slot {slot.upper()}" + (" as a trial" if trial == "1" else ""),
                   {f"root=LABEL={label}", f"arete.slot={slot}", f"arete.trial={trial}", "panic=30"} <= set(cmdline),
                   " ".join(cmdline))
        root_dev = self.shell("awk '$2 == \"/media/root-ro\" {print $1}' /proc/mounts; findfs LABEL=" + label)
        self.check(f"the read-only root is {label}", len(set(root_dev.split())) == 1, root_dev)
        mounted = self.shell("awk '$2 == \"/mnt/arete-boot\" {print $4}' /proc/mounts")
        self.check("ARETE-BOOT is mounted read-only", mounted.split(",")[0] == "ro", mounted)
        grub = self.on_boot_partition("grep -c ONIE /mnt/arete-boot/grub/grub.cfg")
        self.check("grub.cfg on ARETE-BOOT has the ONIE entry", grub.isdigit() and int(grub) > 0, grub)
        failed = set(self.shell("rc-status -a | awk '/stopped|crashed|failed/ {print $1}'").split())
        expected = EXPECTED_FAILED_SERVICES | (set() if areted else {"areted"})
        self.check("only the expected services failed", failed <= expected, " ".join(sorted(failed)))
        status = self.shell("rc-service arete-config status 2>&1")
        self.check("arete-config ran this boot", "started" in status, status)
        # Retried: ssh-ready-ipv4 and -ipv6 wait for eth0's addresses.
        stages = ("kernel", "initramfs", "root-mounted", "arete-config", "areted", "boot-done",
                  "ssh-ready-ipv4", "ssh-ready-ipv6", "asic-ready") + (("dataplane-applied",) if areted else ())
        deadline = time.monotonic() + 60
        while True:
            boot_time = self.shell("arete-boot-time")
            complete = all(f" {stage}\n" in boot_time + "\n" for stage in stages)
            if complete or time.monotonic() > deadline:
                break
            time.sleep(2)
        with open(os.path.join(self.run_dir, "boot-time.txt"), "a") as f:
            f.write(boot_time + "\n\n")
        self.check("arete-boot-time reports every stage", complete, boot_time)

        answered, detail = False, ""
        deadline = time.monotonic() + (60 if areted else 0)
        while time.monotonic() < deadline and not answered:
            done = subprocess.run(["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}",
                                   "--max-time", "5", f"https://127.0.0.1:{self.https_port}/"],
                                  capture_output=True, text=True)
            detail = done.stdout
            answered = done.stdout not in ("", "000")
            if not answered:
                time.sleep(2)
        if areted:
            self.check("areted answers HTTPS on the management port", answered, f"http {detail}")
        # Retried: eth0 may still be waiting for its DHCP lease.
        deadline = time.monotonic() + 60
        while True:
            done = subprocess.run(["ssh", "-i", self.key, "-p", str(self.ssh_port), "-o", "BatchMode=yes",
                                   "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                                   "-o", "ConnectTimeout=10", "root@127.0.0.1", "true"],
                                  capture_output=True, text=True)
            if done.returncode == 0 or time.monotonic() > deadline:
                break
            time.sleep(2)
        self.check("ssh accepts the key from arete-config.txt", done.returncode == 0,
                   done.stderr.strip().splitlines()[-1] if done.stderr.strip() else "")

    def on_boot_partition(self, command):
        """Run a command that reads ARETE-BOOT, mounted read-only at /mnt/arete-boot."""
        return self.shell(command)

    def set_grubenv(self, command):
        """Run a command with ARETE-BOOT remounted read-write at /mnt/arete-boot."""
        return self.shell(f"mount -o remount,rw /mnt/arete-boot && {{ {command}; }};"
                          " mount -o remount,ro /mnt/arete-boot")

    def copy_a_into_b(self):
        copied = self.shell(f"mkdir -p /tmp/b && mount {dev('ARETE-B')} /tmp/b"
                            " && cp -a /media/root-ro/. /tmp/b/ && echo copied; umount /tmp/b"
                            f" && e2label {dev('ARETE-B')} ARETE-B", timeout=300)
        self.check("slot A's image copied into slot B", copied == "copied", copied)

    def write_newer_config(self):
        """Rewrite config.json as a newer build would; return its md5sum line.

        Version 99, and a management field this build cannot parse.
        """
        cfg = "/mnt/config/areted/config.json"
        self.shell(f"sed -i -e '/\"config_version\"/d' -e '1s/^{{/{{\"config_version\": 99,/'"
                   f" -e 's/\"management\": {{/\"management\": {{\"field_from_the_future\": true,/' {cfg}")
        return self.shell(f"md5sum {cfg}")

    def newer_config_scenario(self):
        """Boot with a config.json from a newer build, as after a rollback, then restore it."""
        cfg = "/mnt/config/areted/config.json"
        saved = self.shell(f"cp -p {cfg} /mnt/config/verify-config.json && echo saved")
        self.check("config.json saved", saved == "saved", saved)
        written = self.write_newer_config()
        self.reboot()
        self.boot_checks(areted=False)
        log = self.shell("cat /mnt/config/arete-config.log")
        self.check("arete-config logged that config.json cannot be used",
                   "is version 99" in log and "only its hostname, root password hash and ssh keys" in log,
                   log[-400:])
        self.check("config.json from the newer build is left as it was",
                   self.shell(f"md5sum {cfg}") == written)
        self.shell(f"mv /mnt/config/verify-config.json {cfg}")
        self.reboot()
        self.boot_checks()

    def ssh(self, command, timeout=120):
        """Run a command as root over ssh and return its stdout."""
        done = subprocess.run(["ssh", "-i", self.key, "-p", str(self.ssh_port), "-o", "BatchMode=yes",
                               "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                               "-o", "LogLevel=ERROR", "root@127.0.0.1", command],
                              capture_output=True, text=True, timeout=timeout)
        return done.stdout

    def installed_rootfs_matches_image(self, root="/media/root-ro", what="installed root", image=None):
        """Check the slot mounted at root holds exactly the files of image, unmodified.

        image is an installer; it defaults to the run's installer.
        """
        listing = self.ssh(f"cd {root} && find . -xdev -type f -exec md5sum {{}} +")
        installed = {}
        for line in listing.splitlines():
            digest, name = line.split(None, 1)
            installed[name] = digest
        image = rootfs_files(image or self.installer)
        changed = sorted(n for n in image.keys() & installed.keys() if image[n] != installed[n])
        added = sorted(installed.keys() - image.keys())
        missing = sorted(image.keys() - installed.keys())
        detail = "; ".join(f"{kind}: {' '.join(names[:8])}"
                           for kind, names in (("changed", changed), ("added", added), ("missing", missing))
                           if names)
        self.check(f"{what} matches the image file for file", bool(installed) and not detail, detail)

    def ssh_host_key(self):
        done = subprocess.run(["ssh-keyscan", "-T", "10", "-t", "ed25519", "-p", str(self.ssh_port),
                               "127.0.0.1"], capture_output=True, text=True)
        # "<host> <type> <key>" lines; '#' lines name the host and port.
        keys = [line.split()[1:3] for line in done.stdout.splitlines()
                if line.strip() and not line.startswith("#")]
        return " ".join(keys[0]) if done.returncode == 0 and keys else ""

    def tls_cert(self):
        try:
            return ssl.get_server_certificate(("127.0.0.1", self.https_port), timeout=10)
        except OSError:
            return ""

    def check_identity_kept(self, host_key, cert):
        self.check("ssh host key unchanged", self.ssh_host_key() == host_key)
        self.check("areted TLS certificate unchanged", self.tls_cert() == cert)

    def check_ext4_features(self, label):
        """Check the partition named label has exactly the pinned ext4 features."""
        features = set(self.shell(f"dumpe2fs -h {dev(label)} 2>/dev/null"
                                  " | sed -n 's/^Filesystem features: *//p'").split())
        # needs_recovery only means mounted with an active journal.
        features.discard("needs_recovery")
        self.check(f"{label} has the pinned ext4 features", features == EXT4_FEATURES,
                   f"extra {sorted(features - EXT4_FEATURES)} missing {sorted(EXT4_FEATURES - features)}")

    def grub_files(self):
        """Return one digest of every file under ARETE-BOOT's grub/ but grubenv."""
        return self.on_boot_partition("cd /mnt/arete-boot/grub && find . -type f ! -name grubenv"
                                      " -exec md5sum {} + | sort | md5sum")

    def baseline_boot(self):
        """Wait for the baseline image to boot to ssh and HTTPS, and log in on serial.

        Checks only what the baseline is pinned to: it booted, with its
        own build id.
        """
        self.vm.expect(r"(\S+) login: ", 420)
        serial_login(self.vm)
        release = self.shell("cat /etc/arete-release")
        self.check("baseline booted with its build id",
                   f"ARETE_BUILD_ID={build_id_of(self.installer)}" in release, release)
        deadline = time.monotonic() + 120
        while not (self.ssh_host_key() and self.tls_cert()) and time.monotonic() < deadline:
            time.sleep(2)

    def shell(self, command, timeout=30):
        return serial_run(self.vm, command, timeout)

    def reboot(self):
        self.vm.send("reboot\r")

    def poweroff(self):
        self.vm.send("poweroff\r")
        self.vm.wait_exit(120)

    def copy_from_usb(self, name, dest):
        """Copy a file from the USB drive into the guest."""
        copied = self.shell("modprobe vfat; usb=$(grep -l 1 /sys/block/sd*/removable | cut -d/ -f4);"
                            f" mkdir -p /tmp/usb {os.path.dirname(dest)}"
                            " && mount -t vfat -o ro /dev/${usb}1 /tmp/usb"
                            f" && cp /tmp/usb/{name} {dest} && echo copied; umount /tmp/usb", timeout=120)
        self.check(f"{name} copied from the USB drive to {dest}", copied.endswith("copied"), copied)

    def grubenv(self):
        return self.on_boot_partition("grub-editenv /mnt/arete-boot/grub/grubenv list").split()

    def on_slot_b(self, command):
        """Run a command with ARETE-B mounted read-only at /tmp/b."""
        return self.shell(f"mkdir -p /tmp/b && mount -o ro {dev('ARETE-B')} /tmp/b"
                          f" && {{ {command}; }}; umount /tmp/b", timeout=120)

    def upgrade(self, args, timeout=300):
        """Run arete-upgrade and return (exit code, output)."""
        out = self.shell(f"arete-upgrade {args} 2>&1; echo rc=$?", timeout=timeout)
        body, _, code = out.rpartition("rc=")
        return int(code) if code.isdigit() else None, body.strip()

    def reinstall(self):
        """Run arete-reinstall with the USB drive's installer, as an operator would."""
        self.copy_from_usb("onie-installer", "/mnt/config/onie-installer-arete-verify.bin")
        self.vm.send("arete-reinstall\r")
        self.vm.expect(r"Type 'reinstall' to confirm: ", 30)
        self.vm.send("reinstall\r")


def install_scenario(session):
    """Install from ONIE as on the switch, check the result, and power off."""
    run = session.run
    session.onie_install()
    session.boot_checks()
    labels = ["ONIE-BOOT", *LAYOUT]
    devices = " ".join(f"{name}={dev(name)}" for name in LAYOUT)
    parts = session.shell(f"for e in ONIE-BOOT=$(findfs LABEL=ONIE-BOOT) {devices}; do l=${{e%%=*}};"
                          " p=$(basename ${e#*=}); d=$(ls -d /sys/block/*/$p | cut -d/ -f4);"
                          " echo $l $d $(($(cat /sys/block/$d/$p/size) / 2048)); done")
    found = {f[0]: f[1:] for f in (line.split() for line in parts.splitlines()) if len(f) == 3}
    # The guest kernel may name the disks in either order, so compare
    # parents rather than expect sdb.
    session.check("Arete is installed on the ONIE disk, not the blank one",
                  len(found) == len(labels) and len({d for d, _ in found.values()}) == 1, parts)
    session.check("partition sizes match the layout",
                  all(found.get(label, [None, None])[1] == str(size) for label, size in LAYOUT.items()),
                  parts)
    # grub-install hardcodes the partition number of its own files
    # into the core in the MBR when they are on the same disk.
    boot_dev = session.shell("findfs LABEL=ARETE-BOOT")
    session.check("ARETE-BOOT is partition 3, where GRUB's core looks", boot_dev.endswith("3"), boot_dev)
    session.installed_rootfs_matches_image()
    mountpoints = session.shell("for d in mnt/config mnt/arete-boot mnt/slot; do"
                                " [ -d /media/root-ro/$d ] && echo $d; done")
    session.check("the image ships its own mount points",
                  mountpoints.split() == ["mnt/config", "mnt/arete-boot", "mnt/slot"], mountpoints)
    for label in LAYOUT:
        session.check_ext4_features(label)
    onie_env = session.shell("mkdir -p /tmp/onie-boot"
                             " && mount -o ro,noload $(findfs LABEL=ONIE-BOOT) /tmp/onie-boot"
                             " && grub-editenv /tmp/onie-boot/grub/grubenv list; umount /tmp/onie-boot")
    session.check("ONIE knows a NOS is installed (onie_nos_mode=yes)",
                  "onie_nos_mode=yes" in onie_env.split(), onie_env)
    labels_now = session.shell("; ".join(f"e2label {dev(name)}" for name in LAYOUT))
    session.check("every partition but slot B has its label",
                  labels_now.split("\n") == ["ARETE-BOOT", "ARETE-A", "", "ARETE-CONFIG"], repr(labels_now))
    status = session.shell("arete-upgrade --status")
    session.check("--status: slot B holds no image", "ARETE-B: no image" in status, status)
    session.check("--status shows the install in the log",
                  f"install ok: build {build_id_of(session.installer)} in ARETE-A" in status, status)
    run.host_key, run.cert = session.ssh_host_key(), session.tls_cert()
    session.check("ssh host key readable", run.host_key != "")
    session.check("areted TLS certificate readable", run.cert != "")
    session.poweroff()
    run.installed_disk = session.disk


def reboot_scenario(session):
    """A cold boot of the installed disk, then a reboot: / resets, /mnt/config stays."""
    session.boot_checks()
    session.check_identity_kept(session.run.host_key, session.run.cert)
    tag = str(time.monotonic_ns())
    session.shell(f"echo {tag} > /etc/verify-ephemeral; echo {tag} > /mnt/config/verify-persist; sync")
    session.reboot()
    session.boot_checks()
    root_fs = session.shell("awk '$2 == \"/\" {print $3}' /proc/mounts")
    session.check("root filesystem is an overlay", root_fs == "overlay", root_fs)
    ephemeral = session.shell("cat /etc/verify-ephemeral 2>/dev/null")
    session.check("a file written under / is gone after reboot", ephemeral == "", ephemeral)
    persisted = session.shell("cat /mnt/config/verify-persist 2>/dev/null")
    session.check("a file written to /mnt/config survives reboot", persisted == tag,
                  persisted or "missing")
    session.check_identity_kept(session.run.host_key, session.run.cert)


GRUBENV = "/mnt/arete-boot/grub/grubenv"


def slot_try_active_scenario(session):
    """slot_try naming the active slot boots it normally, not as a trial, and is cleared."""
    session.boot_checks()
    session.set_grubenv(f"grub-editenv {GRUBENV} set slot_try=a")
    session.reboot()
    session.boot_checks(slot="a", trial="0")
    left = session.grubenv()
    session.check("GRUB removed slot_try=a", not any(v.startswith("slot_try=") for v in left), " ".join(left))
    status = session.shell("arete-upgrade --status")
    session.check("--status: steady on A, no unconfirmed trial",
                  "steady on ARETE-A" in status and "not confirmed" not in status, status)


def unlabelled_slot_scenario(session):
    """slot_try=b with slot B unlabelled, as after an install or a cut mid-write: A boots."""
    session.boot_checks()
    session.set_grubenv(f"grub-editenv {GRUBENV} set slot_try=b")
    session.reboot()
    session.boot_checks(slot="a", trial="0")


def onie_then_trial_scenario(session):
    """With next_entry=ONIE and slot_try=b both set, ONIE boots first and the trial waits."""
    session.boot_checks()
    session.copy_a_into_b()
    session.set_grubenv(f"grub-editenv {GRUBENV} set slot_try=b next_entry=ONIE")
    session.reboot()
    session.vm.expect(r"Please press Enter to activate this console", 240)
    session.check("next_entry boots ONIE first", True)
    time.sleep(1)
    session.vm.send("\r")
    time.sleep(1)
    session.vm.send("onie-discovery-stop; reboot\r")
    session.boot_checks(slot="b", trial="1")


def damaged_grubenv_scenario(damage):
    """Return a scenario: damage grubenv with the shell command, then slot A still boots."""
    def scenario(session):
        session.boot_checks()
        session.set_grubenv(damage)
        session.reboot()
        session.boot_checks(slot="a")
    return scenario


def missing_kernel_scenario(session):
    """With slot A's kernel gone, GRUB falls back to slot B."""
    session.boot_checks()
    session.copy_a_into_b()
    moved = session.shell("mount -o remount,rw /media/root-ro"
                          " && mv /media/root-ro/boot/vmlinuz-arete /media/root-ro/boot/vmlinuz-arete.verify"
                          " && echo moved; mount -o remount,ro /media/root-ro")
    session.check("slot A's kernel removed", moved == "moved", moved)
    session.reboot()
    session.boot_checks(slot="b")
    status = session.shell("arete-upgrade --status")
    session.check("--status: unconfirmed on B", "unconfirmed: running ARETE-B" in status, status)
    code, out = session.upgrade("--rollback")
    session.check("--rollback off the active slot is refused (rc 2)", code == 2 and "rolling back refused" in out,
                  f"rc={code} {out}")
    code, out = session.upgrade("--confirm")
    session.check("--confirm adopts B", code == 0 and "kept ARETE-B" in out, f"rc={code} {out}")
    session.reboot()
    session.boot_checks(slot="b")


def newer_config_scenario(session):
    session.boot_checks()
    session.newer_config_scenario()


def apk_scenario(session):
    """apk writes to /boot leave grub.cfg alone, and apk changes vanish on reboot."""
    session.boot_checks()
    grub_cfg = session.on_boot_partition("md5sum /mnt/arete-boot/grub/grub.cfg")
    # The image does not ship intel-ucode, which writes into /boot.
    fixed = session.shell("apk --no-progress add intel-ucode 2>&1; echo rc=$?", timeout=300)
    session.check("apk writes intel-ucode into /boot", fixed.endswith("rc=0"),
                  fixed.splitlines()[-1] if fixed else "")
    session.check("grub's trigger ran and left grub.cfg on ARETE-BOOT alone",
                  re.search(r"Executing grub-\S+\.trigger", fixed) is not None
                  and session.on_boot_partition("md5sum /mnt/arete-boot/grub/grub.cfg") == grub_cfg,
                  fixed)
    added = session.shell("apk --no-progress add tree 2>&1; echo rc=$?", timeout=300)
    session.check("apk add succeeds on the read-only root", added.endswith("rc=0"),
                  added.splitlines()[-1] if added else "")
    session.reboot()
    session.boot_checks()
    gone = session.shell("apk info -e tree")
    session.check("a package added with apk is gone after reboot", gone == "", gone)


def reinstall_scenario(session):
    """arete-reinstall reaches ONIE, reinstalls, and keeps the config partition."""
    session.boot_checks()
    tag = str(time.monotonic_ns())
    session.shell(f"echo {tag} > /mnt/config/verify-marker")
    session.shell(f"e2label {dev('ARETE-B')} ARETE-B")
    session.reinstall()
    session.onie_install(from_usb=False)
    session.boot_checks()
    marker = session.shell("cat /mnt/config/verify-marker 2>/dev/null")
    session.check("config partition kept across reinstall", marker == tag, marker or "marker gone")
    label = session.shell(f"e2label {dev('ARETE-B')}")
    session.check("reinstall leaves slot B without its label", label == "", label)
    session.check_identity_kept(session.run.host_key, session.run.cert)


UPGRADE_BIN = "/mnt/config/upgrade/verify.bin"


def upgrade_scenario(session):
    """FILE writes slot B and arms it; the trial of B boots once; then back on A, roll back, cancel."""
    session.boot_checks()
    build = build_id_of(session.installer)
    session.copy_from_usb("onie-installer", UPGRADE_BIN)
    grub_cfg = session.on_boot_partition("md5sum /mnt/arete-boot/grub/grub.cfg")
    code, out = session.upgrade(UPGRADE_BIN)
    session.check("arete-upgrade writes the image and arms it",
                  code == 0 and f"wrote build {build}" in out and "into ARETE-B" in out, out)
    status = session.shell("arete-upgrade --status")
    session.check("--status: armed for B", "armed: running ARETE-A, the next boot tries ARETE-B once" in status,
                  status)
    label = session.shell(f"e2label {dev('ARETE-B')}")
    session.check("slot B is labelled once written", label == "ARETE-B", label)
    session.shell(f"mkdir -p /tmp/b && mount -o ro {dev('ARETE-B')} /tmp/b")
    session.installed_rootfs_matches_image("/tmp/b", "slot B")
    session.shell("umount /tmp/b")
    session.installed_rootfs_matches_image()
    session.check_ext4_features("ARETE-B")

    session.reboot()
    session.boot_checks(slot="b", trial="1")
    left = session.grubenv()
    session.check("GRUB cleared slot_try before booting the trial",
                  "slot_try=" in left and "slot_active=a" in left, " ".join(left))
    session.check_identity_kept(session.run.host_key, session.run.cert)
    session.check("grub.cfg on ARETE-BOOT unchanged by the upgrade",
                  session.on_boot_partition("md5sum /mnt/arete-boot/grub/grub.cfg") == grub_cfg)
    log = session.shell("tail -n 1 /mnt/config/arete-upgrade.log")
    session.check("the log records the upgrade", f"ok: wrote build {build}" in log, log)
    status = session.shell("arete-upgrade --status")
    session.check("--status: unconfirmed on B", "unconfirmed: running ARETE-B" in status, status)
    for args, why in ((UPGRADE_BIN, "upgrading refused"), ("--rollback", "rolling back refused")):
        code, out = session.upgrade(args)
        session.check(f"{args.split()[-1]} during the trial is refused (rc 2)", code == 2 and why in out,
                      f"rc={code} {out}")
    session.shell(f"mkdir -p /tmp/a && mount -o ro {dev('ARETE-A')} /tmp/a")
    session.installed_rootfs_matches_image("/tmp/a", "slot A")
    session.shell("umount /tmp/a")

    session.reboot()
    session.boot_checks(slot="a")
    code, out = session.upgrade("--rollback")
    session.check("--rollback arms the image already in B", code == 0 and "ARETE-B" in out, f"rc={code} {out}")
    code, out = session.upgrade("--cancel")
    session.check("--cancel drops it", code == 0 and "no longer tries" in out, f"rc={code} {out}")
    status = session.shell("arete-upgrade --status")
    session.check("--status: steady on A", "steady on ARETE-A" in status, status)


def trial_timeout_scenario(session):
    """An unconfirmed trial reboots into the active slot when arete-trial's timer runs out."""
    session.boot_checks()
    session.copy_from_usb("onie-installer", UPGRADE_BIN)
    code, out = session.upgrade(UPGRADE_BIN)
    session.check("slot B written and armed", code == 0, out)
    session.reboot()
    session.boot_checks(slot="b", trial="1")
    motd = session.shell("cat /etc/motd")
    session.check("the trial boot says how to keep it", "arete-upgrade --confirm" in motd, motd)
    # Ends the timer's sleep early, as ten minutes passing would.
    session.shell("pkill -f 'sleep 600'")
    session.boot_checks(slot="a")


# A boot service that never finishes starting or stopping. It first ends
# the trial timer's sleep, as ten minutes passing would.
HANG_SERVICE = """#!/sbin/openrc-run
start() {
    sleep 1
    pkill -f 'sleep 600'
    ewarn "verify-hang: hanging the boot"
    sleep 100000
}
stop() {
    sleep 100000
}
"""


def trial_hung_service_scenario(session):
    """A trial whose boot hangs in a service is still rebooted into the active slot."""
    session.boot_checks()
    session.copy_from_usb("onie-installer", UPGRADE_BIN)
    code, out = session.upgrade(UPGRADE_BIN)
    session.check("slot B written and armed", code == 0, out)
    script = base64.b64encode(HANG_SERVICE.encode()).decode()
    added = session.shell(f"mkdir -p /tmp/b && mount {dev('ARETE-B')} /tmp/b"
                          f" && echo {script} | base64 -d > /tmp/b/etc/init.d/verify-hang"
                          " && chmod 755 /tmp/b/etc/init.d/verify-hang"
                          " && ln -s /etc/init.d/verify-hang /tmp/b/etc/runlevels/boot/verify-hang"
                          " && echo added; umount /tmp/b")
    session.check("a hanging boot service added to slot B", added == "added", added)
    session.reboot()
    session.vm.expect(r"verify-hang: hanging the boot", 240)
    session.check("the trial of B hangs in its boot service", True)
    session.boot_checks(slot="a")


def watchdog_scenario(session):
    """A trial whose userspace stops is reset by the watchdog and returns to the active slot."""
    session.boot_checks()
    status = session.shell("rc-service watchdog status 2>&1; ls /dev/watchdog")
    session.check("the watchdog runs", "started" in status and "/dev/watchdog" in status, status)
    session.copy_from_usb("onie-installer", UPGRADE_BIN)
    code, out = session.upgrade(UPGRADE_BIN)
    session.check("slot B written and armed", code == 0, out)
    session.reboot()
    session.boot_checks(slot="b", trial="1")
    # The daemon dies without the magic close, as in a hang.
    session.shell("kill -9 $(cat /run/watchdog.pid)")
    session.boot_checks(slot="a")


def confirm_scenario(session):
    """A confirmed trial of B stays; a rollback to A that is not confirmed returns to B and says so."""
    session.boot_checks()
    session.copy_from_usb("onie-installer", UPGRADE_BIN)
    code, out = session.upgrade(UPGRADE_BIN)
    session.check("slot B written and armed", code == 0, out)
    session.reboot()
    session.boot_checks(slot="b", trial="1")
    code, out = session.upgrade("--confirm")
    session.check("--confirm keeps B", code == 0 and "kept ARETE-B" in out, f"rc={code} {out}")
    status = session.shell("arete-upgrade --status")
    session.check("--status: steady on B right after the confirm", "steady on ARETE-B" in status, status)
    code, out = session.upgrade("--confirm")
    session.check("a second --confirm is refused (rc 2)", code == 2 and "nothing to confirm" in out,
                  f"rc={code} {out}")
    alive = session.shell("pkill -f 'sleep 600'; sleep 5; echo alive")
    session.check("a confirmed trial outlives its timer", alive.endswith("alive"), alive)
    session.reboot()
    session.boot_checks(slot="b", trial="0")
    session.check_identity_kept(session.run.host_key, session.run.cert)
    code, out = session.upgrade("--rollback")
    session.check("--rollback arms A", code == 0 and "ARETE-A" in out, f"rc={code} {out}")
    session.reboot()
    session.boot_checks(slot="a", trial="1")
    session.reboot()
    session.boot_checks(slot="b", trial="0")
    status = session.shell("arete-upgrade --status")
    session.check("--status: back on B, and the trial of A was not confirmed",
                  "steady on ARETE-B" in status and "last trial was not confirmed" in status, status)


def upgrade_refused_scenario(session):
    """A tampered image and one signed by an unknown key leave slot B and grubenv alone."""
    session.boot_checks()
    marker = session.shell(f"mkdir -p /tmp/b && mount {dev('ARETE-B')} /tmp/b"
                           " && echo kept > /tmp/b/verify-marker && echo written; umount /tmp/b")
    session.check("marker written into slot B", marker == "written", marker)
    for name, why in (("tampered.bin", "does not match its sha256"),
                      ("script-tampered.bin", "does not match its sha256"),
                      ("other-key.bin", "not signed by a key this switch trusts"),
                      ("bad-sig.bin", "does not match the arete-image line"),
                      ("truncated.bin", "incomplete download")):
        session.copy_from_usb(name, f"/mnt/config/upgrade/{name}")
        code, out = session.upgrade(f"/mnt/config/upgrade/{name}")
        session.check(f"{name} refused (rc 2)", code == 2 and why in out,
                      f"rc={code} {out}")
        kept = session.on_slot_b("cat /tmp/b/verify-marker")
        session.check(f"{name}: slot B untouched", kept == "kept", kept)
    for name in ("tampered.bin", "script-tampered.bin"):
        session.shell(f"cp /mnt/config/upgrade/{name} /mnt/config/onie-installer-{name}")
        out = session.shell("arete-reinstall < /dev/null 2>&1; echo rc=$?", timeout=120)
        session.check(f"arete-reinstall refuses {name} before leaving Arete",
                      out.endswith("rc=1") and "did not pass the check" in out, out[-300:])
        session.check(f"arete-reinstall left grubenv alone ({name})",
                      not any(v.startswith("next_entry=") and v != "next_entry=" for v in session.grubenv()),
                      " ".join(session.grubenv()))
        session.shell(f"rm /mnt/config/onie-installer-{name}")
    session.copy_from_usb("onie-installer", UPGRADE_BIN)
    session.shell(f"mount {dev('ARETE-B')} /tmp/b")
    code, out = session.upgrade(UPGRADE_BIN)
    session.shell("umount /tmp/b")
    session.check("a good image is refused while slot B is mounted (rc 2)",
                  code == 2 and "ARETE-B is mounted at /tmp/b" in out, f"rc={code} {out}")
    kept = session.on_slot_b("cat /tmp/b/verify-marker")
    session.check("mounted slot B untouched", kept == "kept", kept)
    code, out = session.upgrade("--dangerous-skip-signature /mnt/config/upgrade/other-key.bin")
    session.check("--dangerous-skip-signature stages the other key's image with a warning",
                  code == 0 and "WARNING: not checking the signature" in out and "signature not checked" in out,
                  f"rc={code} {out}")


def upgrade_power_cut_scenario(session):
    """QEMU killed while an armed slot B is rewritten: A still boots and B cannot be rolled back to."""
    session.boot_checks()
    session.copy_from_usb("onie-installer", UPGRADE_BIN)
    code, out = session.upgrade(UPGRADE_BIN)
    session.check("slot B written and armed once", code == 0, out)
    session.vm.send(f"arete-upgrade {UPGRADE_BIN}\r")
    deadline = time.monotonic() + 120
    writing = False
    while time.monotonic() < deadline and not writing:
        writing = session.ssh("grep -c ' /mnt/slot ' /proc/mounts").strip() == "1"
        if not writing:
            time.sleep(0.2)
    session.check("slot B was being written when the power went", writing)
    label = session.ssh(f"e2label {dev('ARETE-B')}").strip()
    session.check("slot B has no label while it is written", label == "", label)
    env = session.ssh(f"grub-editenv {GRUBENV} list").split()
    session.check("slot_try is unset while slot B is written",
                  "slot_active=a" in env and not any(v.startswith("slot_try=b") for v in env), " ".join(env))
    session.vm.stop()
    session.vm.start()
    session.boot_checks()
    label = session.shell(f"e2label {dev('ARETE-B')}")
    session.check("the half-written slot B has no label", label == "", label)
    code, out = session.upgrade("--rollback")
    session.check("--rollback refuses the half-written slot", code == 2 and "holds no complete image" in out,
                  f"rc={code} {out}")
    code, out = session.upgrade(UPGRADE_BIN)
    session.check("staging again succeeds", code == 0, out)


def upgrade_interrupted_scenario(session):
    """Ctrl-C while slot B is written leaves it mounted; the next stage still works."""
    session.boot_checks()
    session.copy_from_usb("onie-installer", UPGRADE_BIN)
    session.vm.send(f"arete-upgrade {UPGRADE_BIN}\r")
    deadline = time.monotonic() + 120
    writing = False
    while time.monotonic() < deadline and not writing:
        writing = session.ssh("grep -c ' /mnt/slot ' /proc/mounts").strip() == "1"
        if not writing:
            time.sleep(0.2)
    session.check("slot B was being written", writing)
    session.vm.send("\x03")
    left = session.shell("sleep 2; grep -c ' /mnt/slot ' /proc/mounts")
    session.check("the interrupted stage left slot B mounted", left == "1", left)
    code, out = session.upgrade(UPGRADE_BIN)
    session.check("staging again succeeds", code == 0, out)


# Each runs in its own VM on its own overlay of the installed disk.
SCENARIOS = [
    ("reboot", reboot_scenario),
    ("slot-try-active", slot_try_active_scenario),
    ("unlabelled-slot", unlabelled_slot_scenario),
    ("onie-then-trial", onie_then_trial_scenario),
    ("grubenv-nonsense", damaged_grubenv_scenario(f"grub-editenv {GRUBENV} set slot_try=zzz slot_active=zzz")),
    ("grubenv-random", damaged_grubenv_scenario(f"head -c 1024 /dev/urandom > {GRUBENV}")),
    ("grubenv-empty", damaged_grubenv_scenario(f": > {GRUBENV}")),
    ("missing-kernel", missing_kernel_scenario),
    ("newer-config", newer_config_scenario),
    ("apk", apk_scenario),
    ("reinstall", reinstall_scenario),
    ("upgrade", upgrade_scenario),
    ("confirm", confirm_scenario),
    ("trial-timeout", trial_timeout_scenario),
    ("trial-hung-service", trial_hung_service_scenario),
    ("watchdog", watchdog_scenario),
    ("upgrade-refused", upgrade_refused_scenario),
    ("upgrade-power-cut", upgrade_power_cut_scenario),
    ("upgrade-interrupted", upgrade_interrupted_scenario),
]


CROSS_BIN = "/mnt/config/upgrade/cross.bin"


def baseline_install_scenario(session):
    """Install the baseline from ONIE, record its identity, and power off."""
    run = session.run
    session.onie_install()
    session.baseline_boot()
    run.host_key, run.cert = session.ssh_host_key(), session.tls_cert()
    session.check("ssh host key readable", run.host_key != "")
    session.check("areted TLS certificate readable", run.cert != "")
    session.poweroff()
    run.installed_disk = session.disk


def cross_upgrade_scenario(new):
    """Upgrade the baseline install to new, as a switch in the field would be upgraded.

    The baseline's arete-upgrade writes new into B. An unconfirmed trial
    falls back to the baseline; a second trial is confirmed. The new
    image's arete-upgrade then writes A, and its grub-reboot reaches
    ONIE, all under the baseline's GRUB and grub.cfg.
    """
    def scenario(session):
        run = session.run
        session.baseline_boot()
        session.copy_from_usb("cross.bin", CROSS_BIN)
        grub_files = session.grub_files()
        code, out = session.upgrade(CROSS_BIN)
        session.check("the baseline's arete-upgrade writes the new image into B",
                      code == 0 and f"wrote build {build_id_of(new)}" in out and "into ARETE-B" in out, out)

        session.reboot()
        session.boot_checks(slot="b", trial="1", image=new)
        session.installed_rootfs_matches_image(image=new)
        session.check_identity_kept(run.host_key, run.cert)

        # Reboot without a confirm: back to the baseline on A.
        session.reboot()
        session.baseline_boot()
        cmdline = session.shell("cat /proc/cmdline").split()
        session.check("an unconfirmed trial falls back to the baseline on A",
                      {"arete.slot=a", "arete.trial=0"} <= set(cmdline), " ".join(cmdline))
        session.check_identity_kept(run.host_key, run.cert)
        code, out = session.upgrade("--rollback")
        session.check("the baseline's --rollback arms B again", code == 0 and "ARETE-B" in out, f"rc={code} {out}")

        session.reboot()
        session.boot_checks(slot="b", trial="1", image=new)
        code, out = session.upgrade("--confirm")
        session.check("--confirm keeps B", code == 0 and "kept ARETE-B" in out, f"rc={code} {out}")

        code, out = session.upgrade(CROSS_BIN)
        session.check("the new image's arete-upgrade writes A",
                      code == 0 and "into ARETE-A" in out, f"rc={code} {out}")
        session.check_ext4_features("ARETE-A")
        session.reboot()
        session.boot_checks(slot="a", trial="1", image=new)
        code, out = session.upgrade("--confirm")
        session.check("--confirm keeps A", code == 0 and "kept ARETE-A" in out, f"rc={code} {out}")

        session.set_grubenv("grub-reboot --boot-directory=/mnt/arete-boot ONIE")
        session.reboot()
        session.vm.expect(r"Please press Enter to activate this console", 240)
        session.check("the new image's grub-reboot reaches ONIE", True)
        time.sleep(1)
        session.vm.send("\r")
        time.sleep(1)
        session.vm.send("onie-discovery-stop; reboot\r")
        session.boot_checks(slot="a", image=new)
        session.check("GRUB's files on ARETE-BOOT unchanged but grubenv", session.grub_files() == grub_files)
        session.check_identity_kept(run.host_key, run.cert)
    return scenario


def corrupt_installer_scenario(session):
    """ONIE runs an installer whose install.sh is corrupt: it stops at its own sha256 check."""
    vm = session.vm
    vm.expect(r"Please press Enter to activate this console", 180)
    time.sleep(1)
    vm.send("\r")
    time.sleep(1)
    vm.send("onie-discovery-stop; sed -i"
            f" -e 's/^onie_platform=.*/onie_platform={SN2410_PLATFORM}/'"
            f" -e 's/^onie_machine=.*/onie_machine={SN2410_MACHINE}/'"
            " /etc/machine.conf; onie-discovery-start\r")
    out = vm.expect(r"(?s)Checking the installer against its sha256\.\.\. (.*?)(Arete NOS Installer|corrupted)",
                    300)
    session.check("install.sh refuses its corrupt copy before unpacking it",
                  out.group(1).startswith("FAILED") and out.group(2) == "corrupted", out.group(0)[-300:])


def run_one(run, phase, backing, scenario, usb=None):
    """Run one scenario in a fresh VM; return its serial log path."""
    session = Session(run, phase, backing, usb)
    session.vm.start()
    try:
        scenario(session)
    except Timeout as error:
        session.check("reached its last step", False, str(error).splitlines()[0])
    finally:
        session.vm.stop()
    return session.vm.log_path


def parallel_vms():
    """How many 1 GiB guests to run at once: about 1.5 GiB of available memory each."""
    for line in open("/proc/meminfo"):
        if line.startswith("MemAvailable:"):
            return max(1, int(line.split()[1]) * 2 // (3 << 20))
    return 1


def baseline_run(run, installer, results):
    """Return a Run of the installer verify/baseline names, upgrading to installer.

    verify/baseline holds its name, sha256 and URL. Downloads it if
    out/baseline/ does not have it. Returns None after a failed check if
    the baseline cannot be downloaded or has changed.
    """
    try:
        name, digest, url = open(BASELINE_FILE).read().split()
        path = os.path.join(BASELINE_DIR, name)
        fetch_error = None
        if not os.path.exists(path):
            try:
                fetch(url, path, digest)
            except Exception as error:
                fetch_error = error
        if fetch_error:
            problem = f"{path} missing, and the download failed: {fetch_error}"
        elif sha256(path) != digest:
            problem = f"{path} sha256 is not {digest} from verify/baseline"
        else:
            results.check("baseline: installer present and unchanged", True)
            return Run(path, results, run_dir=os.path.join(run.dir, "base"), upgrade_to=installer)
    except Exception as error:  # a broken baseline must not stop the main run
        problem = repr(error)
    results.check("baseline: installer present and unchanged", False, problem)
    return None


def run_scenarios(installer, results):
    run = Run(installer, results)
    print(f"run: {run.dir}", flush=True)
    base = baseline_run(run, installer, results)
    with concurrent.futures.ThreadPoolExecutor(min(2, parallel_vms())) as pool:
        install = pool.submit(run_one, run, "install", ONIE_DISK, install_scenario)
        base_install = base and pool.submit(run_one, base, "baseline-install", ONIE_DISK,
                                            baseline_install_scenario)
        if base_install:
            try:
                base_log = base_install.result()
            except Exception as error:  # a harness bug in the baseline must not stop the main run
                results.check("baseline-install: harness", False, repr(error))
                base_log = None
        log = install.result()
    if run.installed_disk is None:
        print(f"install did not finish; see {log}", flush=True)
        return
    if base and base.installed_disk is None:
        print(f"baseline install did not finish; see {base_log}", flush=True)
        base = None
    workers = min(len(SCENARIOS), parallel_vms())
    print(f"running {len(SCENARIOS)} scenarios, {workers} at a time", flush=True)
    with concurrent.futures.ThreadPoolExecutor(workers) as pool:
        futures = {pool.submit(run_one, run, name, run.installed_disk, scenario): name
                   for name, scenario in SCENARIOS}
        futures[pool.submit(run_one, run, "corrupt-installer", ONIE_DISK, corrupt_installer_scenario,
                            run.corrupt_usb)] = "corrupt-installer"
        if base:
            futures[pool.submit(run_one, base, "cross-upgrade", base.installed_disk,
                                cross_upgrade_scenario(installer))] = "cross-upgrade"
        for future in concurrent.futures.as_completed(futures):
            name = futures[future]
            try:
                future.result()
            except Exception as error:  # a harness bug in one scenario must not hide the others
                results.check(f"{name}: harness", False, repr(error))


def newest_installer():
    candidates = [os.path.join(OUT, n) for n in os.listdir(OUT)
                  if n.startswith("onie-installer-arete-") and n.endswith(".bin")]
    if not candidates:
        sys.exit("no out/onie-installer-arete-*.bin; run `just installer` first")
    return max(candidates, key=os.path.getmtime)


def main():
    installer = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else newest_installer()
    print(f"installer: {installer}", flush=True)
    fetch_onie_iso()
    make_onie_disk()
    results = Results()
    os.makedirs(VERIFY_OUT, exist_ok=True)
    payload = threading.Thread(target=check_payload, args=(installer, results))
    payload.start()
    run_scenarios(installer, results)
    payload.join()
    print(f"\n{len(results.failed)} failed" + (": " + ", ".join(results.failed) if results.failed else ""))
    sys.exit(len(results.failed))


if __name__ == "__main__":
    main()

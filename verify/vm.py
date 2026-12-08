"""A QEMU machine shaped like the SN2410's management side, driven over
its serial console.

Legacy BIOS (SeaBIOS), one SATA disk on AHCI, an e1000e NIC on QEMU
user networking with ports forwarded to localhost, and an optional USB
stick built from a host directory. The serial console is a unix socket;
everything read from it is appended to serial.log in the run directory.

QEMU has no switch ASIC. An optional second e1000e NIC, on a user network
of its own, stands in for one switch port.
"""

import os
import re
import socket
import subprocess
import threading
import time


# The switch port NIC and the network QEMU gives it.
PORT_MAC = "52:54:00:a1:b2:c4"
PORT_NET = "10.0.3.0/24"
PORT_NET6 = "fec1::/64"


class Timeout(Exception):
    pass


class Vm:
    def __init__(self, run_dir, disk, mac="52:54:00:a1:b2:c3", memory_mb=2048,
                 cdrom=None, usb_dir=None, forwards=None, blank_disk=None,
                 port_forwards=None):
        self.run_dir = run_dir
        self.disk = disk
        self.disk_format = "qcow2" if disk.endswith(".qcow2") else "raw"
        # An empty disk on the first SATA port, so the boot disk is not
        # the first disk the kernel finds.
        self.blank_disk = blank_disk
        self.mac = mac
        self.memory_mb = memory_mb
        self.cdrom = cdrom
        self.usb_dir = usb_dir
        # guest port -> host port on 127.0.0.1
        self.forwards = forwards or {}
        # The same for the switch port NIC; None leaves that NIC out.
        self.port_forwards = port_forwards
        self.serial_path = os.path.join(run_dir, "serial.sock")
        self.log_path = os.path.join(run_dir, "serial.log")
        self.pid_path = os.path.join(run_dir, "qemu.pid")
        self.process = None
        self.serial = None
        self.output = ""
        self.cursor = 0
        self.lock = threading.Condition()

    def command(self):
        def forward(forwards):
            return "".join(f",hostfwd=tcp:127.0.0.1:{host}-:{guest}"
                           for guest, host in forwards.items())
        args = [
            "qemu-system-x86_64",
            "-machine", "q35,accel=kvm", "-cpu", "host",
            # The ICH9 TCO watchdog resets the machine, as on the switch.
            "-global", "ICH9-LPC.noreboot=off", "-watchdog-action", "reset",
            "-m", str(self.memory_mb), "-smp", "2",
            "-display", "none", "-monitor", "none",
            "-serial", f"unix:{self.serial_path},server=on,wait=on",
            "-pidfile", self.pid_path,
            "-device", "ahci,id=ahci",
            "-drive", f"id=disk,file={self.disk},format={self.disk_format},if=none",
            "-device", f"ide-hd,drive=disk,bus=ahci.{2 if self.blank_disk else 0},bootindex=1",
            "-netdev", "user,id=mgmt" + forward(self.forwards),
            "-device", f"e1000e,netdev=mgmt,mac={self.mac}",
        ]
        if self.port_forwards is not None:
            # After the management NIC, so it has the higher PCI address.
            args += [
                "-netdev", f"user,id=port,net={PORT_NET},ipv6-net={PORT_NET6}"
                + forward(self.port_forwards),
                "-device", f"e1000e,netdev=port,mac={PORT_MAC}",
            ]
        if self.blank_disk:
            args += [
                "-drive", f"id=blank,file={self.blank_disk},format=raw,if=none",
                "-device", "ide-hd,drive=blank,bus=ahci.0",
            ]
        if self.cdrom:
            args += [
                "-drive", f"id=cd,file={self.cdrom},format=raw,if=none,media=cdrom,readonly=on",
                "-device", "ide-cd,drive=cd,bus=ahci.1,bootindex=0",
            ]
        if self.usb_dir:
            args += [
                "-device", "qemu-xhci,id=xhci",
                "-drive", f"id=usb,file=fat:ro:{self.usb_dir},format=raw,if=none,readonly=on",
                "-device", "usb-storage,drive=usb,bus=xhci.0,removable=on",
            ]
        return args

    def start(self):
        os.makedirs(self.run_dir, exist_ok=True)
        for path in (self.serial_path, self.pid_path):
            if os.path.exists(path):
                os.unlink(path)
        log = open(os.path.join(self.run_dir, "qemu.log"), "w")
        self.process = subprocess.Popen(self.command(), stdout=log, stderr=log)
        # QEMU waits for the console connection before running the guest,
        # so no early output is lost.
        deadline = time.monotonic() + 10
        while True:
            try:
                self.serial = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.serial.connect(self.serial_path)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                self.serial.close()
                if self.process.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError(f"qemu did not start, see {self.run_dir}/qemu.log")
                time.sleep(0.1)
        threading.Thread(target=self._read, args=(self.serial,), daemon=True).start()

    def _read(self, serial):
        with open(self.log_path, "a", errors="replace") as log:
            while True:
                try:
                    data = serial.recv(4096)
                except OSError:  # stop() closed it
                    break
                if not data:
                    break
                text = data.decode(errors="replace").replace("\r", "")
                log.write(text)
                log.flush()
                with self.lock:
                    self.output += text
                    self.lock.notify_all()

    def expect(self, pattern, timeout):
        """Wait for pattern to appear after the last match and return the match."""
        regex = re.compile(pattern)
        deadline = time.monotonic() + timeout
        with self.lock:
            while True:
                match = regex.search(self.output, self.cursor)
                if match:
                    self.cursor = match.end()
                    return match
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self.process.poll() is not None:
                    tail = self.output[-2000:]
                    raise Timeout(f"no match for {pattern!r} within {timeout}s; last output:\n{tail}")
                self.lock.wait(remaining)

    def send(self, text):
        self.serial.sendall(text.encode())

    def wait_exit(self, timeout):
        """Wait for the guest to power QEMU off."""
        try:
            self.process.wait(timeout)
        except subprocess.TimeoutExpired:
            raise Timeout(f"qemu still running {timeout}s after poweroff")

    def stop(self):
        """Kill the QEMU this object started, by its recorded PID."""
        if self.process and self.process.poll() is None:
            self.process.kill()
            self.process.wait()
        if self.serial:
            self.serial.close()

"""Run as root under unshare -n. No host network changes."""
import fcntl
import os
import select
import socket
import struct
import subprocess
import sys
import time

def ip(*args):
    subprocess.run(["ip", *args], check=True)

tun = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
fcntl.ioctl(tun, 0x400454ca, struct.pack("16sH", b"xraytun", 0x1001))
ip("link", "set", "xraytun", "up")
ip("link", "add", "test-in", "type", "veth", "peer", "name", "test-out")
ip("link", "set", "test-in", "up")
ip("link", "set", "test-out", "up")
process = subprocess.Popen([sys.argv[1], "ebpf-attach", "test-in", sys.argv[2]], stdout=subprocess.PIPE)
try:
    assert process.stdout.readline().strip() == b"Attached"
    sender = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sender.bind(("test-out", 0))
    def send(destination):
        header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 1, 0, 64, 17, 0,
                             socket.inet_aton("192.168.1.2"), socket.inet_aton(destination))
        packet = header + struct.pack("!HHHH", 40000, 443, 8, 0)
        sender.send(bytes.fromhex("0200000000010200000000020800") + packet)
    send("1.1.1.1")
    deadline = time.monotonic() + 2
    received = b""
    while time.monotonic() < deadline:
        if select.select([tun], [], [], 0.1)[0]:
            received = os.read(tun, 2048)
            if received[0] >> 4 == 4:
                break
    assert received and received[0] >> 4 == 4, f"public L3 packet missing: {received.hex()}"
    assert received[16:20] == socket.inet_aton("1.1.1.1")
    send("192.168.1.1")
    deadline = time.monotonic() + 0.3
    while time.monotonic() < deadline:
        if select.select([tun], [], [], 0.05)[0]:
            received = os.read(tun, 2048)
            assert received[0] >> 4 != 4, "private traffic entered TUN"
    print("PASS: public UDP redirected as L3; private destination bypassed")
finally:
    process.terminate()
    process.wait(timeout=5)
    os.close(tun)

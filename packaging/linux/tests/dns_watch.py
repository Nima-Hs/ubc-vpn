"""Prints the name of every DNS question sent or received on an interface.

For packaging/linux/tests/systemd.sh, run as root on a throwaway CI runner, to
show which way a lookup of a made-up name goes. Says "watching" once it
listens. Only plain DNS over UDP over IPv4 counts, which is what the test's
lookups are.

Usage: python3 -I dns_watch.py <interface>
"""

import socket
import sys

ETH_P_IP = 0x0800
ETH_P_ALL = 0x0003


def question(packet: bytes) -> str | None:
    """The name asked about in an IPv4 packet to UDP port 53, if it is one."""
    if len(packet) < 28 or packet[0] >> 4 != 4 or packet[9] != 17:
        return None
    udp = packet[(packet[0] & 15) * 4 :]
    if len(udp) < 8 or int.from_bytes(udp[2:4], "big") != 53:
        return None
    labels, rest = [], udp[8 + 12 :]
    while rest and 0 < rest[0] < 64:
        labels.append(rest[1 : 1 + rest[0]].decode("ascii", "replace").lower())
        rest = rest[1 + rest[0] :]
    return ".".join(labels)


def main() -> None:
    # Without the link's own header, which the tunnel has none of.
    listener = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_ALL))
    listener.bind((sys.argv[1], ETH_P_ALL))
    print("watching", flush=True)
    while True:
        packet, source = listener.recvfrom(65535)
        if source[1] == ETH_P_IP and (name := question(packet)):
            print(name, flush=True)


if __name__ == "__main__":
    main()

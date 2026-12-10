#!/usr/bin/env python3
"""Send one UDP datagram, for generating a known egress packet.

Usage:
    python3 send_datagram.py
    python3 send_datagram.py 1.1.1.1 44444
    python3 send_datagram.py 93.184.215.14 44445 --payload hello
"""
import argparse
import socket


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("ip", nargs="?", default="93.184.215.14")
    p.add_argument("port", nargs="?", type=int, default=44445)
    p.add_argument("--payload", default="hello")
    args = p.parse_args()

    payload = args.payload.encode()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        # __sk_buff.remote_ip4/remote_port come from the socket's connected
        # peer. sendto() on an unconnected socket leaves them zero, and the
        # probe keys the packet as 0.0.0.0:0.
        s.connect((args.ip, args.port))
        s.send(payload)

    print(f"sent {len(payload)} bytes to {args.ip}:{args.port}")


if __name__ == "__main__":
    main()

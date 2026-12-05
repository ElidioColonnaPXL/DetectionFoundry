"""Replay test cases through wazuh-logtest. Runs INSIDE the Wazuh manager container.

Usage: python3 logtest_client.py cases.json  ->  prints a JSON list of results.

Talks to the logtest Unix socket directly (4-byte little-endian length + JSON), the
same protocol the Wazuh API uses. Cases that share a ``session`` key reuse one logtest
session, which is how frequency/correlation rules are tested.
"""
import json
import socket
import struct
import sys

SOCKET = "/var/ossec/queue/sockets/logtest"


def send(request):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(SOCKET)
    body = json.dumps(request).encode()
    sock.sendall(struct.pack("<I", len(body)) + body)
    size = struct.unpack("<I", sock.recv(4))[0]
    data = b""
    while len(data) < size:
        data += sock.recv(size - len(data))
    sock.close()
    return json.loads(data)


def main(path):
    cases = json.load(open(path))
    tokens = {}
    results = []
    for case in cases:
        fired = []
        for event in case["events"]:
            params = {"event": event, "log_format": case["log_format"], "location": case["location"]}
            if case.get("session") in tokens:
                params["token"] = tokens[case["session"]]
            reply = send({"version": 1, "origin": {"name": "foundry", "module": "foundry"},
                          "command": "log_processing", "parameters": params})
            data = reply.get("data", {})
            if case.get("session"):
                tokens[case["session"]] = data.get("token")
            rule = data.get("output", {}).get("rule", {})
            fired.append(rule.get("id"))
        results.append({"key": case["key"], "fired": fired, "messages": data.get("messages", [])})
    print(json.dumps(results))


if __name__ == "__main__":
    main(sys.argv[1])

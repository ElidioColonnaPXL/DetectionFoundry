"""Compile YARA rules with YARA-X and test them against synthetic fixtures.

No malware is stored in this repository. A fixture is described in ``tests/yara.yml``
as a list of strings; the test harness writes them into a minimal, non-executable PE
container (or a plain blob) at test time:

    positive:
      - name: keydis-string-set
        pe: true
        ascii: ["/api/v10/channels/%s/messages", ...]
        wide: []
    negative:
      - name: discord-bot-library
        pe: true
        ascii: ["/api/v10/channels/%s/messages"]
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

import yara_x


def compile_rules(path: Path) -> yara_x.Rules:
    compiler = yara_x.Compiler()
    compiler.add_source(path.read_text(encoding="utf-8"), origin=path.as_posix())
    return compiler.build()


def minimal_pe(payload: bytes) -> bytes:
    """Build a structurally valid PE32 image with one section that holds ``payload``.

    The image has no code and no entry point worth running; it only exists so that
    rules gated on ``pe.is_pe`` can be tested without shipping a real sample.
    """
    file_align = 0x200
    section_align = 0x1000
    headers_size = 0x200
    raw_size = (len(payload) + file_align - 1) // file_align * file_align or file_align

    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)  # e_lfanew

    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, 0x0102)
    optional = bytearray(0xE0)
    struct.pack_into("<HBB", optional, 0, 0x10B, 14, 0)          # magic PE32, linker version
    struct.pack_into("<I", optional, 4, raw_size)                  # SizeOfCode
    struct.pack_into("<I", optional, 16, section_align)            # AddressOfEntryPoint
    struct.pack_into("<I", optional, 20, section_align)            # BaseOfCode
    struct.pack_into("<I", optional, 28, 0x400000)                 # ImageBase
    struct.pack_into("<II", optional, 32, section_align, file_align)
    struct.pack_into("<HH", optional, 40, 6, 0)                    # OS version
    struct.pack_into("<HH", optional, 48, 6, 0)                    # subsystem version
    struct.pack_into("<I", optional, 56, section_align * 2)        # SizeOfImage
    struct.pack_into("<I", optional, 60, headers_size)             # SizeOfHeaders
    struct.pack_into("<H", optional, 68, 3)                        # Subsystem: console
    struct.pack_into("<IIII", optional, 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<I", optional, 92, 16)                       # NumberOfRvaAndSizes

    section = struct.pack(
        "<8sIIIIIIHHI", b".rdata\x00\x00", len(payload), section_align, raw_size,
        headers_size, 0, 0, 0, 0, 0x40000040,
    )
    header = bytes(dos) + b"PE\x00\x00" + coff + bytes(optional) + section
    header = header.ljust(headers_size, b"\x00")
    return header + payload.ljust(raw_size, b"\x00")


def build_fixture(spec: dict[str, Any]) -> bytes:
    parts = [s.encode("ascii") for s in spec.get("ascii", [])]
    parts += [s.encode("utf-16-le") for s in spec.get("wide", [])]
    blob = b"\x00\x00".join(parts) + b"\x00"
    return minimal_pe(blob) if spec.get("pe") else blob


def matching_rules(rules: yara_x.Rules, data: bytes) -> list[str]:
    return [r.identifier for r in rules.scan(data).matching_rules]

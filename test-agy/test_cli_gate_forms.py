#!/usr/bin/env python3
"""Совместимость гейтов agy с формами проверки eligibility в CLI 1.5.x/1.6.x.

Antigravity CLI 1.5.26+/1.5.32 перекомпилировала проверки:
  * backend.IneligibilityFromResult — между cmp и jne появился выравнивающий nop
    (0f 1f 40 00), поэтому старая сигнатура CLI_GATE_X64 не совпадает;
  * backend.(*ServerBackend).handleAuthResult / checkConsumerPlanEligibility —
    проверка AuthResult через rcx: test rcx,rcx ; je ; cmp byte[rcx+8],0 ; jne.
  * arm64 handleAuthResult: фикс должен не только увести ветку в eligible, но и
    записать hasValidAuth=true (mov w2,#1 ; strb w2,[x0,#8] ; b eligible), причём
    цель ветки берётся из immediate исходной tbnz (ComputedGate).

Проверяется на синтетических байтах, что новые под-гейты находятся, патчат все
вхождения и распознаются после патча.

Запуск из корня репозитория:
    python test-agy/test_cli_gate_forms.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "source"))

from patcher.agy import patcher as agy  # noqa: E402
from patcher.utils.atomic import apply_patches_to_data  # noqa: E402


def _nop_block():
    return (
        b"\x48\x85\xc0"                     # test rax,rax
        b"\x0f\x84\x11\x22\x33\x44"         # je  ...
        b"\x80\x78\x08\x00"                 # cmp  byte[rax+8],0
        b"\x0f\x1f\x40\x00"                 # nop  dword[rax]
        b"\x0f\x85\x55\x66\x77\x88"         # jne  ...
    )


def _rcx_block():
    return (
        b"\x48\x85\xc9"                     # test rcx,rcx
        b"\x0f\x84\x11\x22\x33\x44"         # je  ...
        b"\x80\x79\x08\x00"                 # cmp  byte[rcx+8],0
        b"\x0f\x85\x55\x66\x77\x88"         # jne  ...
    )


def _arm64_w2_block(imm14=0x5b):
    tbnz = 0x37000000 | ((imm14 & 0x3FFF) << 5) | 2   # tbnz w2,#0,<+imm14*4>
    return (
        b"\x21\x01\x00\xb5"                 # cbnz x1,error
        b"\x00\x01\x00\xb4"                 # cbz  x0,eligible
        b"\x02\x20\x40\x39"                 # ldrb w2,[x0,#8]
        + tbnz.to_bytes(4, "little")
        + b"\x59\x96\xfe\x97"               # bl   check_helper
    )


class CliGateFormTests(unittest.TestCase):
    def _matches(self, data):
        return [
            (kind, list(offs), gate)
            for kind, offs, gate in agy.CLI_GATE.resolve_all(data)
        ]

    def test_nop_form_detected_and_patched(self):
        data = bytearray(b"\xcc" * 64 + _nop_block() + b"\xcc" * 64)
        matches = self._matches(data)
        self.assertEqual(len(matches), 1)
        kind, offs, gate = matches[0]
        self.assertEqual(kind, "unpatched")
        self.assertEqual(gate.desc, "eligibility screen off (x64, nop)")
        self.assertEqual(offs, [64 + 9])

        patched = apply_patches_to_data(bytearray(data), [(offs[0], gate)])
        self.assertEqual(patched[64 + 9:64 + 13], b"\x48\x85\xc0\x90")
        self.assertEqual(self._matches(patched)[0][0], "patched")

    def test_rcx_form_detected_and_patched(self):
        data = bytearray(b"\xcc" * 64 + _rcx_block() + b"\xcc" * 64)
        matches = self._matches(data)
        self.assertEqual(len(matches), 1)
        kind, offs, gate = matches[0]
        self.assertEqual(kind, "unpatched")
        self.assertEqual(gate.desc, "eligibility screen off (x64, rcx)")
        self.assertEqual(offs, [64 + 9])

        patched = apply_patches_to_data(bytearray(data), [(offs[0], gate)])
        self.assertEqual(patched[64 + 9:64 + 13], b"\xc6\x41\x08\x01")
        self.assertEqual(self._matches(patched)[0][0], "patched")

    def test_rcx_form_patches_all_sites(self):
        block = _rcx_block()
        data = bytearray(
            b"\xcc" * 64 + block + b"\xcc" * 64 + block + b"\xcc" * 64
        )
        matches = self._matches(data)
        self.assertEqual(len(matches), 1)
        kind, offs, gate = matches[0]
        self.assertEqual(kind, "unpatched")
        self.assertEqual(
            offs, [64 + 9, 64 + len(block) + 64 + 9]
        )

        patched = apply_patches_to_data(
            bytearray(data), [(off, gate) for off in offs]
        )
        for off in offs:
            self.assertEqual(patched[off:off + 4], b"\xc6\x41\x08\x01")
        self.assertEqual(self._matches(patched)[0][0], "patched")

    def test_arm64_w2_form_detected_and_patched(self):
        for imm14 in (0x5b, 0x10):
            with self.subTest(imm14=imm14):
                data = bytearray(b"\xcc" * 64 + _arm64_w2_block(imm14) + b"\xcc" * 64)
                matches = self._matches(data)
                self.assertEqual(len(matches), 1)
                kind, offs, gate = matches[0]
                self.assertEqual(kind, "unpatched")
                self.assertEqual(gate.desc, "eligibility screen off (arm64, w2)")
                self.assertEqual(offs, [64 + 8])

                # mov w2,#1 ; strb w2,[x0,#8] ; b <тот же target>
                want = (
                    b"\x22\x00\x80\x52"
                    b"\x02\x20\x00\x39"
                    + (0x14000000 | ((imm14 - 1) & 0x3FFFFFF)).to_bytes(4, "little")
                )
                self.assertEqual(gate.fix, want)
                patched = apply_patches_to_data(bytearray(data), [(offs[0], gate)])
                self.assertEqual(patched[64 + 8:64 + 20], want)
                self.assertEqual(self._matches(patched)[0][0], "patched")


if __name__ == "__main__":
    unittest.main(verbosity=2)

#!/usr/bin/env python3
"""Совместимость Manager-гейта (language_server) с формами проверки hasValidAuth.

Antigravity 2.40+/2.41 перекомпилировала проверку hasValidAuth в
authclient.(*PersonalAuthValidator).Validate: загрузка токена из стека теперь
идёт с disp32-смещением (48 8b 94 24 xx xx xx xx) вместо короткой формы
[rsp+disp8]. Тест проверяет на синтетических байтах, что:
  1. новый x64-гейт находится, уникален и патчится (и распознаётся после патча);
  2. смещение стека может быть любым (0x90 в 2.40, 0x88 в 2.41.1);
  3. старая короткая форма по-прежнему находится и патчится.

Запуск из корня репозитория:
    python test-agy/test_manager_gate.py
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "source"))

from patcher.manager import patcher as mgr  # noqa: E402
from patcher.utils.atomic import apply_patches_to_data  # noqa: E402


def _disp32_block(disp):
    return (
        b"\x80\x78\x08\x00\x74\x47"                          # cmp byte[rax+8],0 ; je
        b"\x48\x8b\x94\x24" + disp.to_bytes(4, "little")     # mov rdx,[rsp+disp32]
        + b"\x48\x89\x50\x60"                                # mov [rax+0x60],rdx
        + b"\x48\x8b\x94\x24\x90\x00\x00\x00"                # mov rdx,[rsp+0x90]
    )


def _short_block():
    return (
        b"\x80\x78\x08\x00\x74\x2d"                          # cmp byte[rax+8],0 ; je
        b"\x48\x8b\x44\x24\x08"                              # mov rax,[rsp+8]
        b"\x48\x89\x44\x60"                                  # mov [r?+0x60],rax
    )


def _arm64_w4x3_block(ldp_stack):
    return (
        b"\x64\x20\x40\x39"              # ldrb w4,[x3,#8]
        b"\xa4\x01\x00\x36"              # tbz  w4,#0,skip
        + ldp_stack                       # ldp  x4,x5,[sp,#disp]
        + b"\x64\x14\x06\xa9"            # stp  x4,x5,[x3,#0x60]
    )


class ManagerGateTests(unittest.TestCase):
    def test_arm64_w4x3_form_detected_and_patched(self):
        # ldp x4,x5,[sp,#0x98] (app 2.42.0) и [sp,#0xa8] (CLI 1.6.1)
        for ldp in (b"\xe4\x97\x49\xa9", b"\xe4\x97\x4a\xa9"):
            with self.subTest(ldp=ldp.hex()):
                data = bytearray(b"\xcc" * 64 + _arm64_w4x3_block(ldp) + b"\xcc" * 64)
                kind, off, gate = mgr.MANAGER_GATE.resolve(data)
                self.assertEqual(kind, "unpatched")
                self.assertEqual(gate.desc, "hasValidAuth=true (arm64, w4/x3)")
                self.assertEqual(data[off:off + 8], b"\x64\x20\x40\x39\xa4\x01\x00\x36")

                patched = apply_patches_to_data(bytearray(data), [(off, gate)])
                self.assertEqual(patched[off:off + 8],
                                 b"\x24\x00\x80\x52\x64\x20\x00\x39")
                self.assertEqual(len(patched), len(data))
                self.assertEqual(mgr.MANAGER_GATE.resolve(patched)[0], "patched")

    def test_disp32_form_detected_and_patched(self):
        for disp in (0x90, 0x88):
            with self.subTest(disp=hex(disp)):
                data = bytearray(b"\xcc" * 64 + _disp32_block(disp) + b"\xcc" * 64)
                kind, off, gate = mgr.MANAGER_GATE.resolve(data)
                self.assertEqual(kind, "unpatched")
                self.assertEqual(gate.desc, "hasValidAuth=true (x64, disp32)")
                self.assertEqual(data[off:off + 6], b"\x80\x78\x08\x00\x74\x47")

                patched = apply_patches_to_data(bytearray(data), [(off, gate)])
                self.assertEqual(patched[off:off + 6], b"\xc6\x40\x08\x01\x90\x90")
                self.assertEqual(len(patched), len(data))
                self.assertEqual(mgr.MANAGER_GATE.resolve(patched)[0], "patched")

    def test_legacy_short_form_still_supported(self):
        data = bytearray(b"\xcc" * 64 + _short_block() + b"\xcc" * 64)
        kind, off, gate = mgr.MANAGER_GATE.resolve(data)
        self.assertEqual(kind, "unpatched")
        self.assertEqual(gate.desc, "hasValidAuth=true (x64)")
        patched = apply_patches_to_data(bytearray(data), [(off, gate)])
        self.assertEqual(mgr.MANAGER_GATE.resolve(patched)[0], "patched")

    def test_duplicate_disp32_form_is_rejected(self):
        block = _disp32_block(0x88)
        data = bytearray(b"\xcc" * 64 + block + b"\xcc" * 64 + block + b"\xcc" * 64)
        with self.assertRaises(LookupError):
            mgr.MANAGER_GATE.resolve(data)


if __name__ == "__main__":
    unittest.main(verbosity=2)

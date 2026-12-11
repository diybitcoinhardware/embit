from unittest import TestCase
from embit.script import Script, p2wpkh, p2sh, p2pkh, p2tr
from embit.ec import PrivateKey
from embit.hashes import hash160
from embit.base import EmbitError


class ScriptTest(TestCase):
    def test_from_addr(self):
        pk = PrivateKey(b"\x11" * 32)
        scripts = [
            p2wpkh(pk),
            p2pkh(pk),
            p2sh(p2wpkh(pk)),
            p2tr(pk),
        ]
        for sc in scripts:
            self.assertEqual(sc, Script.from_address(sc.address()))

    def test_from_uppercase_addr(self):
        pk = PrivateKey(b"\x11" * 32)
        for sc in [p2wpkh(pk), p2tr(pk)]:
            addr = sc.address()
            self.assertEqual(sc, Script.from_address(addr.upper()))

    def test_from_mixed_case_addr_fails(self):
        addr = p2wpkh(PrivateKey(b"\x11" * 32)).address()
        with self.assertRaises(EmbitError):
            Script.from_address(addr[:2].upper() + addr[2:])

    def test_push(self):
        pk = PrivateKey(b"\x11" * 32)
        sc = Script(b"\x00")
        sc.push(hash160(pk.sec()))
        self.assertEqual(sc, p2wpkh(pk))

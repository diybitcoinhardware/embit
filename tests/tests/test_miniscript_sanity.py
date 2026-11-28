"""Miniscript sanity (BIP 379), verdicts checked against Core's getdescriptorinfo"""

import time
from binascii import hexlify
from unittest import TestCase
from embit.ec import PrivateKey
from embit.descriptor import Descriptor
from embit.descriptor.arguments import Key, Number
from embit.descriptor.errors import DescriptorError
from embit.descriptor.miniscript import (
    AndV,
    Miniscript,
    Multi,
    MultiA,
    OrD,
    Pk,
    V,
)
from embit.descriptor.taptree import TapLeaf


def key(i):
    secret = bytes(30) + bytes([(i + 1) >> 8, (i + 1) & 255])
    return hexlify(PrivateKey(secret).get_public_key().sec()).decode()


KEYS = [key(i) for i in range(121)]


class MiniscriptSanityTest(TestCase):
    def test_deep_nesting_is_linear(self):

        class CountedPk(Pk):
            calls = 0

            def equivalent(self):
                CountedPk.calls += 1
                return Pk.equivalent(self)

        tp = {"taproot": True}
        k = Key.from_string(KEYS[0], taproot=True)
        tree = CountedPk(k, **tp)
        for _ in range(50):
            tree = OrD(tree, Pk(k, **tp), **tp)
        t = time.time()
        tree.verify()
        tree.properties
        self.assertEqual(CountedPk.calls, 2)
        self.assertTrue(time.time() - t < 1)

    def test_context_mismatch(self):
        a, b, c = KEYS[:3]
        ms = "and_v(v:pk(%s),multi_a(1,%s,%s))" % (a, b, c)
        with self.assertRaises(DescriptorError):
            Descriptor(Miniscript.from_string(ms, taproot=True))
        with self.assertRaises(DescriptorError):
            Descriptor(
                Miniscript.from_string("multi_a(1,%s,%s)" % (a, b), taproot=True),
                sh=True,
                wsh=False,
            )
        a, b, c = [Key.from_string(k) for k in KEYS[:3]]
        tp = {"taproot": True}
        with self.assertRaises(DescriptorError):
            TapLeaf(AndV(V(Multi(Number(1), a, b), **tp), Pk(c, **tp), **tp))
        with self.assertRaises(DescriptorError):
            Descriptor(AndV(V(MultiA(Number(1), a, b, **tp)), Pk(c)))

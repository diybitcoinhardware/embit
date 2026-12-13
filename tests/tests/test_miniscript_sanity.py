"""Miniscript sanity (BIP 379), verdicts checked against Core's getdescriptorinfo"""

import sys
import time
from binascii import hexlify
from unittest import TestCase, skipIf
from embit.bip32 import HDKey
from embit.ec import PrivateKey
from embit.descriptor import Descriptor
from embit.descriptor.arguments import Key, Number
from embit.descriptor.errors import DescriptorError
from embit.descriptor.miniscript import (
    AndV,
    Miniscript,
    Multi,
    MultiA,
    Older,
    OrD,
    OrI,
    Pk,
    S,
    Thresh,
    V,
)
from embit.descriptor.taptree import TapLeaf


def key(i):
    secret = bytes(30) + bytes([(i + 1) >> 8, (i + 1) & 255])
    return hexlify(PrivateKey(secret).get_public_key().sec()).decode()


KEYS = [key(i) for i in range(121)]
INTERNAL = key(1000)
H32 = "00" * 32
H20 = "11" * 20


def wsh(ms):
    return Descriptor.from_string("wsh(%s)" % ms)


def sh(ms):
    return Descriptor.from_string("sh(%s)" % ms)


def tr(ms):
    return Descriptor.from_string("tr(%s,%s)" % (INTERNAL, ms))


def hash_chain(n, end, older=False):
    if older:
        end = "and_v(v:older(2),%s)" % end
    for _ in range(n):
        end = "and_v(v:sha256(%s),%s)" % (H32, end)
    return end


def multi_chain(last_k):
    def multi(i, k):
        return "multi(%d,%s)" % (k, ",".join(KEYS[20 * i : 20 * i + 20]))

    ms = multi(4, last_k)
    for i in range(3, -1, -1):
        ms = "and_v(v:%s,%s)" % (multi(i, 20), ms)
    return ms


def pad(ms, n):
    while n:
        if n >= 42:
            n, ms = n - 39, "and_v(v:sha256(%s),%s)" % (H32, ms)
        elif n % 3 == 0 or n > 5:
            n, ms = n - 3, "and_v(v:older(1),%s)" % ms
        else:
            n, ms = 0, "and_v(v:older(%d),%s)" % (17 if n == 4 else 128, ms)
    return ms


class MiniscriptSanityTest(TestCase):
    def assert_rejected(self, ms, contexts=(wsh, tr)):
        for ctx in contexts:
            with self.assertRaises(DescriptorError, msg="%s(%s)" % (ctx.__name__, ms)):
                ctx(ms)

    def assert_accepted(self, ms, contexts=(wsh, tr)):
        for ctx in contexts:
            ctx(ms)

    def test_needs_signature(self):
        for ms in ["u:1", "1", "older(10)", "sha256(%s)" % H32, "ripemd160(%s)" % H20]:
            self.assert_rejected(ms)
            self.assert_rejected(
                ms, [lambda ms: Descriptor.from_string("sh(wsh(%s))" % ms)]
            )
        self.assert_accepted("pk(%s)" % KEYS[0])
        self.assert_accepted("and_v(v:pk(%s),older(10))" % KEYS[0])

    def test_satisfiable(self):
        for ms in ["u:0", "jjdv:0", "0", "and_v(v:pk(%s),0)" % KEYS[0]]:
            self.assert_rejected(ms)
        self.assert_accepted("or_d(pk(%s),0)" % KEYS[0])

    def test_malleable(self):
        a, b = KEYS[:2]
        for ms in [
            "and_b(pk(%s),s:or_d(ndv:older(1),1))" % a,
            "and_v(v:pk(%s),or_d(sha256(%s),pk(%s)))" % (a, H32, b),
        ]:
            self.assert_rejected(ms)
        self.assert_accepted("and_v(v:pk(%s),or_d(pk(%s),sha256(%s)))" % (a, b, H32))

    def test_timelock_mix(self):
        a, b = KEYS[:2]
        for ms in [
            "and_v(v:after(1),and_v(v:after(500000000),pk(%s)))" % a,
            "and_v(v:older(1),and_v(v:older(4194304),pk(%s)))" % a,
            "thresh(2,pk(%s),s:pk(%s),sln:after(1),sln:after(500000000))" % (a, b),
        ]:
            self.assert_rejected(ms)
        for ms in [
            "or_i(and_v(v:after(1),pk(%s)),and_v(v:after(500000000),pk(%s)))" % (a, b),
            "and_v(v:after(1),and_v(v:older(4194304),pk(%s)))" % a,
            "and_v(v:after(499999999),pk(%s))" % a,
            "and_v(v:older(4194303),pk(%s))" % a,
        ]:
            self.assert_accepted(ms)

    def test_distinct_keys(self):
        a, b = KEYS[:2]
        xpub = HDKey.from_seed(bytes(32)).to_public().to_base58()
        for ms in [
            "and_v(v:pk(%s),pk(%s))" % (a, a),
            "or_d(pk(%s),and_v(v:pkh(%s),older(10)))" % (a, a),
            "and_v(v:pk(%s/<0;1>/*),pk(%s/<0;1>/*))" % (xpub, xpub),
            "and_v(v:pk(%s/<0;1>/*),pk(%s/<0;2>/*))" % (xpub, xpub),
        ]:
            self.assert_rejected(ms)
            with self.assertRaises(DescriptorError):
                Descriptor.from_string("sh(wsh(%s))" % ms)
        self.assert_rejected("and_v(v:pk(%s),multi(1,%s,%s))" % (a, b, a), [wsh])
        self.assert_accepted("and_v(v:pk(%s/<0;1>/*),pk(%s/<2;3>/*))" % (xpub, xpub))
        self.assert_accepted("multi(1,%s,%s)" % (a, a), [wsh])
        self.assert_accepted("sortedmulti(1,%s,%s)" % (a, a), [wsh])

    def test_sh(self):
        """Core refuses miniscript in sh(), embit keeps it but checks it"""
        a, b = KEYS[:2]
        for ms in [
            "older(10)",
            "sha256(%s)" % H32,
            "or_d(pk(%s),older(10))" % a,
            "and_v(v:pk(%s),pk(%s))" % (a, a),
            "and_v(v:pk(%s),or_d(sha256(%s),pk(%s)))" % (a, H32, b),
            "multi(1,%s)" % ",".join(KEYS[:16]),
        ]:
            self.assert_rejected(ms, [sh])
        for ms in [
            "pk(%s)" % a,
            "or_b(pk(%s),s:pk(%s))" % (a, b),
            "multi(1,%s,%s)" % (a, a),
            "multi(1,%s)" % ",".join(KEYS[:15]),
        ]:
            self.assert_accepted(ms, [sh])

    def test_ops_limit(self):
        """201 ops in P2WSH, no limit in tapscript"""
        pk = "pk(%s)" % KEYS[0]
        pkh = "pkh(%s)" % KEYS[0]
        multi = "multi(1,%s)" % ",".join(KEYS[100:120])
        self.assert_accepted(hash_chain(50, pk))
        self.assert_accepted(hash_chain(49, pkh))
        self.assert_accepted(hash_chain(45, multi), [wsh])
        self.assert_rejected(hash_chain(49, pkh, True), [wsh])
        self.assert_rejected(hash_chain(50, pkh), [wsh])
        self.assert_rejected(hash_chain(45, multi, True), [wsh])
        self.assert_accepted(hash_chain(49, pkh, True), [tr])
        self.assert_accepted(hash_chain(50, pkh), [tr])

    def test_p2wsh_stack_limit(self):
        """100 witness items"""
        wsh(multi_chain(15))
        with self.assertRaises(DescriptorError):
            wsh(multi_chain(16))

    def test_tapscript_stack_limit(self):
        """1000 stack items"""

        def thresh(n):
            subs = ["s:pk(%s)" % KEYS[i % len(KEYS)] for i in range(1, n)]
            return "thresh(1,pk(%s),%s)" % (KEYS[0], ",".join(subs))

        Miniscript.from_string(thresh(999), taproot=True).verify_sane()
        with self.assertRaises(DescriptorError):
            Miniscript.from_string(thresh(1000), taproot=True).verify_sane()
        with self.assertRaises(DescriptorError):
            Miniscript.from_string(thresh(999)).verify_sane()

    def test_p2wsh_script_size(self):
        multis = [
            "multi(1,%s)" % ",".join(KEYS[20 * i : 20 * i + 20]) for i in range(5)
        ]
        base = "or_i(or_i(%s,%s),or_i(%s,or_i(%s,%s)))" % tuple(multis)
        size = len(Miniscript.from_string(base).compile())
        ok, too_big = pad(base, 3600 - size), pad(base, 3601 - size)
        self.assertEqual(len(Miniscript.from_string(ok).compile()), 3600)
        self.assertEqual(len(Miniscript.from_string(too_big).compile()), 3601)
        wsh(ok)
        with self.assertRaises(DescriptorError):
            wsh(too_big)

    @skipIf(sys.implementation.name == "micropython", "330kB script")
    def test_tapscript_script_size(self):
        """329482 bytes"""
        k = Key.from_string(KEYS[0], taproot=True)

        def tree(leaves):
            if len(leaves) == 1:
                return leaves[0]
            h = len(leaves) // 2
            return OrI(tree(leaves[:h]), tree(leaves[h:]), taproot=True)

        sizes = [808] * 4 + [807] * 8
        base = tree([MultiA(Number(1), *([k] * n), taproot=True) for n in sizes])
        for last, size in ((1, 329482), (17, 329483)):
            ms = base
            for n in [1] * 10 + [last]:
                older = Older(Number(n), taproot=True)
                ms = AndV(V(older, taproot=True), ms, taproot=True)
            self.assertEqual(len(ms.compile()), size)
            if size == 329482:
                ms.verify_sane()
            else:
                with self.assertRaises(DescriptorError):
                    ms.verify_sane()

    def test_valid_vectors_still_parse(self):
        a, b, c = KEYS[:3]
        for d in [
            "wsh(multi(2,%s,%s,%s))" % (a, b, c),
            "wsh(sortedmulti(2,%s,%s,%s))" % (a, b, c),
            "sh(wsh(multi(2,%s,%s)))" % (a, b),
            "wsh(multi(1,%s))" % ",".join(KEYS[:20]),
            "wsh(pkh(%s))" % H20,
            "wsh(and_v(v:pk(%s),pkh(%s)))" % (a, H20),
            "tr(%s,pkh(%s))" % (INTERNAL, H20),
            "tr(%s,multi_a(1,%s,%s))" % (INTERNAL, a, b),
            "tr(%s,sortedmulti_a(1,%s,%s))" % (INTERNAL, a, b),
        ]:
            Descriptor.from_string(d)

    def test_non_top_level_verify(self):
        for ms in ["pk_k(%s)" % KEYS[0], "v:pk(%s)" % KEYS[0], "s:pk(%s)" % KEYS[0]]:
            Miniscript.from_string(ms).verify()
        with self.assertRaises(DescriptorError):
            Miniscript.from_string("v:pk(%s)" % KEYS[0]).verify_sane()

    def test_multi_a_is_not_n(self):
        ms = "j:multi_a(1,%s,%s)" % tuple(KEYS[:2])
        with self.assertRaises(DescriptorError):
            Miniscript.from_string(ms, taproot=True).verify()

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
        tree.verify_sane()
        self.assertEqual(CountedPk.calls, 3)
        self.assertTrue(time.time() - t < 1)
        ms = Miniscript.from_string(hash_chain(50, "pk(%s)" % KEYS[0]))
        t = time.time()
        ms.verify_sane()
        self.assertTrue(time.time() - t < 1)

    def test_derived_trees_are_not_recomputed(self):

        class CountedThresh(Thresh):
            calls = 0

            def calc_stack(self):
                CountedThresh.calls += 1
                return Thresh.calc_stack(self)

        a, b = [Key.from_string(k) for k in KEYS[:2]]
        desc = Descriptor(CountedThresh(Number(2), Pk(a), S(Pk(b))))
        self.assertEqual(CountedThresh.calls, 1)
        for derived in (desc.derive(0), desc.branch(0), desc.to_public()):
            self.assertEqual(str(derived), str(desc))
            derived.derive(1)
        self.assertEqual(CountedThresh.calls, 1)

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

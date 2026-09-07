from binascii import hexlify, unhexlify
from unittest import TestCase
import sys
from embit.ec import PublicKey, PrivateKey, SchnorrSig, Signature, secp256k1
from io import BytesIO

# secret key, aux_rand, message, signature: BIP-340 test vectors 0 to 2
BIP340_VECTORS = [
    (
        "0000000000000000000000000000000000000000000000000000000000000003",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
        "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0",
    ),
    (
        "b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
        "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de3341"
        "8906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a",
    ),
    (
        "c90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b14e5c9",
        "c87aa53824b4d7ae2eb035a2b5bbbccc080e76cdc6d1692c4b0b62d798e6d906",
        "7e2d58d8b3bcdf1abadec7829054f90dda9805aab56c77333024b9d0a508b75c",
        "5831aaeed7b44bb74e5eab94ba9d4294c49bcf2a60728d8b4c200f50dd313c1b"
        "ab745879a5ad954a72c45a91c3a51d3c7adea98d82f8481e0e1e03674a6f3fb7",
    ),
]

if sys.implementation.name == "micropython":
    print("[tests] ECC backend: micropython integrated secp256k1")
elif hasattr(secp256k1, "_secp"):
    library_path = getattr(secp256k1._secp, "_name", "<unknown>")
    print(
        "[tests] ECC backend: system libsecp256k1 via ctypes (%s)" % library_path
    )
else:
    print("[tests] ECC backend: pure-Python fallback (no system libsecp256k1)")


class ECCTest(TestCase):
    def test_identity(self):
        """1 * G"""
        answer = (
            b"0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179"
            b"8483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
        )
        one = 1
        bone = one.to_bytes(32, "big")
        g = secp256k1.ec_pubkey_create(bone)
        der = secp256k1.ec_pubkey_serialize(g, secp256k1.EC_UNCOMPRESSED)
        g_hex = hexlify(der)
        self.assertEqual(answer, g_hex)

    def test_bip340_vectors(self):
        for sec, aux, msg, sig in BIP340_VECTORS:
            sec, aux, msg = unhexlify(sec), unhexlify(aux), unhexlify(msg)
            got = secp256k1.schnorrsig_sign(msg, sec, None, aux)
            self.assertEqual(hexlify(got).decode(), sig)
            pub = PrivateKey(sec).get_public_key()
            self.assertTrue(pub.schnorr_verify(SchnorrSig(got), msg))
            self.assertFalse(pub.schnorr_verify(SchnorrSig(got), b"x" * 32))

    def test_schnorr_sign_default_aux_is_zero_bytes(self):
        # vector 0 has an all-zero aux, which is what schnorr_sign() uses
        sec, aux, msg, sig = BIP340_VECTORS[0]
        got = PrivateKey(unhexlify(sec)).schnorr_sign(unhexlify(msg))
        self.assertEqual(hexlify(got.serialize()).decode(), sig)

    def test_grind(self):
        pk = PrivateKey(b"1" * 32)
        msgs = [bytes([i] * 32) for i in range(255)]
        for msg in msgs:
            sig = pk.sign(msg)
            der = sig.serialize()
            # low R is grinded
            self.assertTrue(len(der) <= 70)

    def test_pubkeys(self):
        valid_keys = [
            (
                b"1" * 32,
                True,
                "036930f46dd0b16d866d59d1054aa63298b357499cd1862ef16f3f55f1cafceb82",
            ),
            (
                b"\x00" * 31 + b"\x01",
                False,
                (
                    "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179"
                    "8483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
                ),
            ),
        ]
        pub2 = PublicKey.from_string(
            "026930f46dd0b16d866d59d1054aa63298b357499cd1862ef16f3f55f1cafceb82"
        )
        for secret, compressed, sec in valid_keys:
            priv = PrivateKey(secret, compressed=compressed)
            pub = priv.get_public_key()
            # check str works
            str(priv)
            str(pub)
            self.assertEqual(str(pub), sec)
            self.assertEqual(pub, PublicKey.from_string(sec))
            pub.compressed = not pub.compressed
            # compressed and uncompressed are considered different now
            self.assertFalse(pub == PublicKey.from_string(sec))
            s = BytesIO()
            self.assertEqual(pub.write_to(s), 33 + 32 * int(not pub.compressed))
            self.assertEqual(priv.write_to(s), 32)
            # round trip
            self.assertEqual(PrivateKey.parse(priv.serialize()), priv)
            self.assertEqual(PublicKey.parse(pub.serialize()), pub)
            # sign random message
            msg = b"5" * 32
            sig = priv.sign(msg)
            self.assertTrue(pub.verify(sig, msg))
            # round trip
            self.assertEqual(Signature.parse(sig.serialize()), sig)
            # checks of the operators
            self.assertEqual(priv < pub, priv.sec() < pub.sec())
            self.assertEqual(priv > pub, priv.sec() > pub.sec())
            self.assertEqual(pub2 < pub, pub2 < priv)
            self.assertEqual(pub2 > pub, pub2 > priv)
            self.assertEqual(priv, priv)
            self.assertEqual(pub, pub)
            self.assertEqual(str(priv), priv.wif())
            self.assertEqual(str(priv), priv.to_base58())
            hash(priv)
            hash(pub)

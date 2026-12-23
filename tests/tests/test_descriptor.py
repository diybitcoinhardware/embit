from unittest import TestCase
from binascii import hexlify, unhexlify
from embit.descriptor import Descriptor, Key
from embit.descriptor.arguments import KeyHash, Number
from embit.descriptor.miniscript import Miniscript, OPERATORS, WRAPPERS
from embit.descriptor.taptree import TapTree, TapLeaf
from embit.descriptor.errors import MiniscriptError
from embit.descriptor.checksum import add_checksum, DescriptorError
from embit.networks import NETWORKS
from embit import bip32, ec
from embit.psbt import OutputScope, DerivationPath
from embit.script import Script


def _account(seed_byte, path):
    root = bip32.HDKey.from_seed(
        bytes([seed_byte] * 32), version=NETWORKS["test"]["xprv"]
    )
    xpub = root.derive(path).to_public()
    return "[%s%s]%s" % (hexlify(root.my_fingerprint).decode(), path[1:], xpub)


def _scope(desc, idx, branch_index=0):
    derived = desc.derive(idx, branch_index=branch_index)
    scope = OutputScope()
    scope.script_pubkey = derived.script_pubkey()
    scope.redeem_script = derived.redeem_script()
    scope.witness_script = derived.witness_script()
    for k in derived.keys:
        der = DerivationPath(k.origin.fingerprint, k.origin.derivation)
        scope.bip32_derivations[k.get_public_key()] = der
    return scope


class DescriptorTest(TestCase):
    def test_descriptor_checksum_validation(self):
        body = (
            "wpkh([de41e56d/84'/1'/0']"
            "tpubDCdxmvzJ5QBjTN8oCjjyT2V58AyZvA1fkmCeZRC75QMoaHcVP2m45Bv3hmnR7"
            "ttAwkb2UNYyoXdHVt4gwBqRrJqLUU2JrM43HippxiWpHra/0/*)"
        )
        parsed = Descriptor.from_string(body)
        self.assertEqual(str(Descriptor.from_string(body + "#lj5cryhp")), str(parsed))
        for suffix in (
            "#lj5cryhq",
            "#deadbeef",
            "#",
            "#lj5cryh",
            "#lj5cryhpq",
            "#LJ5CRYHP",
            "#lj5cryhp#extra",
            "#lj5cryhp trailing",
        ):
            self.assertRaises(DescriptorError, Descriptor.from_string, body + suffix)
        self.assertRaises(
            DescriptorError,
            Descriptor.from_string,
            body.replace("/0/*", "/1/*") + "#lj5cryhp",
        )
        self.assertRaises(DescriptorError, Descriptor.from_string, body + "garbage")

    def test_legacy_multisig_key_limit(self):
        keys = [
            hexlify(
                ec.PrivateKey(i.to_bytes(32, "big")).get_public_key().sec()
            ).decode()
            for i in range(1, 22)
        ]
        for operator in ("multi", "sortedmulti"):
            valid = "%s(2,%s)" % (operator, ",".join(keys[:20]))
            miniscript = Miniscript.from_string(valid)
            miniscript.verify()
            self.assertEqual(miniscript.compile()[-1:], b"\xae")

            invalid = "%s(2,%s)" % (operator, ",".join(keys))
            with self.assertRaises(MiniscriptError):
                Miniscript.from_string(invalid).verify()
            with self.assertRaises(MiniscriptError):
                Descriptor.from_string("wsh(%s)" % invalid)

    def test_taproot_multisig_can_exceed_twenty_keys(self):
        keys = [
            hexlify(
                ec.PrivateKey(i.to_bytes(32, "big")).get_public_key().xonly()
            ).decode()
            for i in range(1, 22)
        ]
        for operator in ("multi_a", "sortedmulti_a"):
            miniscript = Miniscript.from_string(
                "%s(2,%s)" % (operator, ",".join(keys)), taproot=True
            )
            miniscript.verify()
            self.assertEqual(miniscript.compile()[-1:], b"\x9c")

    def test_desc_checksum(self):
        """Tests descriptor checksums"""
        desc = (
            "wpkh([c1684a69/84'/1'/0']tpubDDY2HTrz5YTJGe4dejjxgiiuex6Gfu7Ca21z"
            "EkCf7GcWpPhpM172yt9aeJqWg5zD7n6gUFfnFJeyMokc54rCQ9tWLjs9VaZHxV95g"
            "6RYjf5/1/*)#2zrpegx5"
        )
        self.assertEqual(add_checksum(desc.split("#")[0]), desc)
        self.assertRaises(DescriptorError, add_checksum, " ✘")

    def test_descriptors(self):
        keys = [
            "[abcdef12/84h/22h]xpub6F6wWxm8F64iBHNhyaoh3QKCuuMUY5pfPPr1H1WuZXUXeXtZ21qjFN5ykaqnLL1jtPEFB9d94CyZrcYWKVdSiJKQ6mLGEB5sfrGFBpg6wgA/<0;1>/*",
            "03e7d285b4817f83f724cd29394da75dfc84fe639ed147a944e7e6064703b14130",
            "[12345678/44h/12]xpub6BwcvdstHTJtLpp1WxUiQCYERWSB66XY5JrCpw71GAJxcJ6s2AiUoEK4Nzt6UDaTmanUiSe6TY2RoFturKNLXeWBhwBF6WBNghr8cr7qnjk/<0;1>/*",
            "[12345a78/42h/15]03e7d285b4817f83f724cd29394da75dfc84fe639ed147a944e7e6064703b14130",
        ]

        dd = [
            (
                "wsh(or_d("
                "c:pk_k(020e0338c96a8870479f2396c373cc7696ba124e8635d41b0ea581112b67817261),"
                "c:pk_k(0250863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b2352)"
                "))",
                "21020e0338c96a8870479f2396c373cc7696ba124e8635d41b0ea581112b67817261ac7364210250863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b2352ac68",
                1,
            ),
            # # pkh - 8e5d7457d33a978d1c3c1e440f92a195e00cc7d8
            # ("wsh(v:pk_h(03e7d285b4817f83f724cd29394da75dfc84fe639ed147a944e7e6064703b14130))", None),
            (
                "sh(wsh(and_v(or_c(pk(%s),or_c(pk(%s),v:older(1000))),pk(%s))))"
                % tuple(keys[-3:]),
                "2103e7d285b4817f83f724cd29394da75dfc84fe639ed147a944e7e6064703b14130ac642103b8fa5d5959fa4027ccbf0736a86ccde4242e3051ea363437b4ff0d52598d7cecac6402e803b26968682103e7d285b4817f83f724cd29394da75dfc84fe639ed147a944e7e6064703b14130ac",
                2,
            ),
            (
                "sh(or_b(pk(%s),s:pk(%s)))" % tuple(keys[:2]),
                "2103801b3a4e3ca0d61d469445621561c47f6c1424d0fd353a44c2c3ebb84ae78f59ac7c2103e7d285b4817f83f724cd29394da75dfc84fe639ed147a944e7e6064703b14130ac9b",
                2,
            ),
            (
                "wsh(or_d(pk(%s),pkh(%s)))" % tuple(keys[-2:]),
                "2103b8fa5d5959fa4027ccbf0736a86ccde4242e3051ea363437b4ff0d52598d7cecac736476a9148e5d7457d33a978d1c3c1e440f92a195e00cc7d888ac68",
                2,
            ),
            (
                "wsh(and_v(v:pk(%s),or_d(pk(%s),older(12960))))" % tuple(keys[:2]),
                "2103801b3a4e3ca0d61d469445621561c47f6c1424d0fd353a44c2c3ebb84ae78f59ad2103e7d285b4817f83f724cd29394da75dfc84fe639ed147a944e7e6064703b14130ac736402a032b268",
                2,
            ),
            (
                "wsh(andor(pk(%s),older(1008),pk(%s)))" % tuple(keys[:2]),
                "2103801b3a4e3ca0d61d469445621561c47f6c1424d0fd353a44c2c3ebb84ae78f59ac642103e7d285b4817f83f724cd29394da75dfc84fe639ed147a944e7e6064703b14130ac6702f003b268",
                2,
            ),
            (
                "wsh(t:or_c(pk(%s),and_v(v:pk(%s),or_c(pk(%s),v:hash160(e7d285b4817f83f724cd29394da75dfc84fe639e)))))"
                % tuple(keys[:3]),
                "2103801b3a4e3ca0d61d469445621561c47f6c1424d0fd353a44c2c3ebb84ae78f59ac642103e7d285b4817f83f724cd29394da75dfc84fe639ed147a944e7e6064703b14130ad2103b8fa5d5959fa4027ccbf0736a86ccde4242e3051ea363437b4ff0d52598d7cecac6482012088a914e7d285b4817f83f724cd29394da75dfc84fe639e88686851",
                2,
            ),
            (
                "wsh(andor(pk(%s),or_i(and_v(v:pkh(%s),hash160(e7d285b4817f83f724cd29394da75dfc84fe639e)),older(1008)),pk(%s)))"
                % tuple(keys[:3]),
                "2103801b3a4e3ca0d61d469445621561c47f6c1424d0fd353a44c2c3ebb84ae78f59ac642103b8fa5d5959fa4027ccbf0736a86ccde4242e3051ea363437b4ff0d52598d7cecac676376a9148e5d7457d33a978d1c3c1e440f92a195e00cc7d888ad82012088a914e7d285b4817f83f724cd29394da75dfc84fe639e876702f003b26868",
                2,
            ),
            (
                "wsh(multi(2,%s,%s,%s))" % tuple(keys[:3]),
                "522103801b3a4e3ca0d61d469445621561c47f6c1424d0fd353a44c2c3ebb84ae78f592103e7d285b4817f83f724cd29394da75dfc84fe639ed147a944e7e6064703b141302103b8fa5d5959fa4027ccbf0736a86ccde4242e3051ea363437b4ff0d52598d7cec53ae",
                2,
            ),
            # TODO: invalid miniscript for segwit, but valid for taproot
            # ("wsh(thresh(3,pk(%s),s:pk(%s),s:pk(%s),sdv:older(12960)))" % tuple(keys[:3]),
            #  "2103801b3a4e3ca0d61d469445621561c47f6c1424d0fd353a44c2c3ebb84ae78f59ac7c2103e7d285b4817f83f724cd29394da75dfc84fe639ed147a944e7e6064703b14130ac937c2103b8fa5d5959fa4027ccbf0736a86ccde4242e3051ea363437b4ff0d52598d7cecac937c766302a032b26968935387"),
            (
                "wsh(multi(10,"
                "0373b665b6fe153c5872de1344339ee60588491257d2c34567aa026af237143a6c,"
                "02916ee61974fc4892afb2d3cad4c13472138b5521411de24a78910afb97b95f22,"
                "0244efc096ea3b7df99071b1cfa1630144e20d8ccd1540e726034a051aa1802d3b,"
                "02d9c51dc3f4088d5ce0b83f188fb14901b98c1c9e8cf771c49b7b441e56272b8a,"
                "03094990a34af21ef3ed766c8e0cb1e44f5e0d80412bbe00a2ade82a024ca91d23,"
                "02722a386ad0f6d7f1261808a3e70fab143303bd2264283486411c3183ea3ed1c3,"
                "036070b1f2995d8ffda8478ef55affd39795689a3982d54b12180397b1ad1f5f75,"
                "026515fa7603c10c44f6d316ae7592b5899d46d87ac1e574ec53de8b59f95efad6,"
                "038c8f919f70062c084376223fd8b4f0c08958e70499df496411dde83a1bb64b0d,"
                "02d0ea7084e344b56625277b074d15a15301b9d96b0b2dd9fc905e01fc3de408e1))",
                "5a210373b665b6fe153c5872de1344339ee60588491257d2c34567aa026af237143a6c2102916ee61974fc4892afb2d3cad4c13472138b5521411de24a78910afb97b95f22210244efc096ea3b7df99071b1cfa1630144e20d8ccd1540e726034a051aa1802d3b2102d9c51dc3f4088d5ce0b83f188fb14901b98c1c9e8cf771c49b7b441e56272b8a2103094990a34af21ef3ed766c8e0cb1e44f5e0d80412bbe00a2ade82a024ca91d232102722a386ad0f6d7f1261808a3e70fab143303bd2264283486411c3183ea3ed1c321036070b1f2995d8ffda8478ef55affd39795689a3982d54b12180397b1ad1f5f7521026515fa7603c10c44f6d316ae7592b5899d46d87ac1e574ec53de8b59f95efad621038c8f919f70062c084376223fd8b4f0c08958e70499df496411dde83a1bb64b0d2102d0ea7084e344b56625277b074d15a15301b9d96b0b2dd9fc905e01fc3de408e15aae",
                1,
            ),
            (
                "wsh(andor("
                "multi(4,"
                "036070b1f2995d8ffda8478ef55affd39795689a3982d54b12180397b1ad1f5f75,"
                "026515fa7603c10c44f6d316ae7592b5899d46d87ac1e574ec53de8b59f95efad6,"
                "038c8f919f70062c084376223fd8b4f0c08958e70499df496411dde83a1bb64b0d,"
                "02d0ea7084e344b56625277b074d15a15301b9d96b0b2dd9fc905e01fc3de408e1),"
                "and_v("
                "v:multi(6,"
                "03856d447f1b890cc6e0e0114cd5bac58662c37ce7f458c458b72bd396597edfc7,"
                "03e080e99896384aa8a07da837b2042a4c0d824eeaa8d51e6c9cff20682be75d4f,"
                "02c6d258e728005d4d00e55ac4b87786df507921b3ba3efec244a47f4a2e61b4b0,"
                "02edfc1d6088f9b6470ed4550d8bf2326ebebc0464a7f78581fa7283fc54edecf0,"
                "02f3630d1f51b2ebaaf1c7ebae9c24318279d4cff5ad16cb290b6d26edf96dca9c,"
                "0353ecc8e7b1cc90d405cd6fc9d9f24d44b6b5649abc2773f28a6ca4fa7a4cd629),"
                "older(144)),"
                "thresh(5,"
                "pkh(1ad3ca2d247b8e8888e41f89ac8bef217d83f33f),"
                "a:pkh(f94f2eadc9c1bc3a8b8c2c6364af2c070fd41206),"
                "a:pkh(3c306c2c97e4ba62ac0d7fb3965aba66b28e8959),"
                "a:pkh(ba7b9e846eb6b16420976c6bead54d9bb2b08d35),"
                "a:pkh(379ed952eb4740386acc59c2d28d9aa62e63968d),"
                "a:pkh(c30d2795e70b1ee6f8af0b33d9460d60cfcf10b3))))",
                "5421036070b1f2995d8ffda8478ef55affd39795689a3982d54b12180397b1ad1f5f7521026515fa7603c10c44f6d316ae7592b5899d46d87ac1e574ec53de8b59f95efad621038c8f919f70062c084376223fd8b4f0c08958e70499df496411dde83a1bb64b0d2102d0ea7084e344b56625277b074d15a15301b9d96b0b2dd9fc905e01fc3de408e154ae6476a9141ad3ca2d247b8e8888e41f89ac8bef217d83f33f88ac6b76a914f94f2eadc9c1bc3a8b8c2c6364af2c070fd4120688ac6c936b76a9143c306c2c97e4ba62ac0d7fb3965aba66b28e895988ac6c936b76a914ba7b9e846eb6b16420976c6bead54d9bb2b08d3588ac6c936b76a914379ed952eb4740386acc59c2d28d9aa62e63968d88ac6c936b76a914c30d2795e70b1ee6f8af0b33d9460d60cfcf10b388ac6c93558767562103856d447f1b890cc6e0e0114cd5bac58662c37ce7f458c458b72bd396597edfc72103e080e99896384aa8a07da837b2042a4c0d824eeaa8d51e6c9cff20682be75d4f2102c6d258e728005d4d00e55ac4b87786df507921b3ba3efec244a47f4a2e61b4b02102edfc1d6088f9b6470ed4550d8bf2326ebebc0464a7f78581fa7283fc54edecf02102f3630d1f51b2ebaaf1c7ebae9c24318279d4cff5ad16cb290b6d26edf96dca9c210353ecc8e7b1cc90d405cd6fc9d9f24d44b6b5649abc2773f28a6ca4fa7a4cd62956af029000b268",
                1,
            ),
            (
                "wsh(sortedmulti(2,%s,%s,%s))" % tuple(keys[:3]),
                "522103801b3a4e3ca0d61d469445621561c47f6c1424d0fd353a44c2c3ebb84ae78f592103b8fa5d5959fa4027ccbf0736a86ccde4242e3051ea363437b4ff0d52598d7cec2103e7d285b4817f83f724cd29394da75dfc84fe639ed147a944e7e6064703b1413053ae",
                2,
            ),
            (
                "wsh(sortedmulti(2,%s,%s,%s))" % tuple(key.replace("<0;1>", "0") for key in keys[:3]),
                "522103801b3a4e3ca0d61d469445621561c47f6c1424d0fd353a44c2c3ebb84ae78f592103b8fa5d5959fa4027ccbf0736a86ccde4242e3051ea363437b4ff0d52598d7cec2103e7d285b4817f83f724cd29394da75dfc84fe639ed147a944e7e6064703b1413053ae",
                1,
            ),
            ("wpkh(%s)" % keys[0], "0014f8f93df2160de8fd3ca716e2f905c74da3f9839f", 2,),
            ("sh(wpkh(%s))" % keys[0], "0014f8f93df2160de8fd3ca716e2f905c74da3f9839f", 2,),
            ("pkh(%s)" % keys[0], "76a914f8f93df2160de8fd3ca716e2f905c74da3f9839f88ac", 2,),
        ]

        error_cases = [1,2,3,4,5,6,7,8,11]
        for i, (d, a, n_branches) in enumerate(dd):
            if i in error_cases:
                self.assertRaises(DescriptorError, Descriptor.from_string, d)
            else:
                sc = Descriptor.from_string(d)
                self.assertEqual(str(sc), d)
                # get top level script
                scc = sc.witness_script() or sc.redeem_script() or sc.script_pubkey()
                self.assertEqual(len(scc.data), sc.script_len)
                schex = hexlify(scc.data).decode()
                self.assertEqual(schex, a)
                self.assertEqual(str(sc), d)
                assert sc.num_branches == n_branches

    def test_descriptor_from_string_validation(self):
        """These tests don't verify taproot scripts"""
        # TODO: add support for taproot scripts

        # valid
        keys = [
            # # LIANA_MINISCRIPT_DESCRIPTOR
            "wsh(or_d(pk([55f8fc5d/48'/0'/0'/2']xpub6EKmKYGYc1WY6t9d3d9SksR8keSaPZbFa6tqsGiH4xVxx8d2YyxSX7WG6yXEX3CmG54dPCxaapDw1XsjwCmfoqP7tbsAeqMVfKvqSAu4ndy/<0;1>/*),and_v(v:pkh([3e15470d/48'/0'/0'/2']xpub6F2P6Pz5KLPgCc6pTBd2xxCunaSYWc8CdkL28W5z15pJrN3aCYY7mCUAkCMtqrgT2wdhAGgRnJxAkCCUpGKoXKxQ57yffEGmPwtYA3DEXwu/<0;1>/*),older(6))))#x09nw3rv",

            # # LIANA_TAPROOT_MINISCRIPT_DESCRIPTOR
            "tr([55f8fc5d/48'/0'/0'/2']xpub6EKmKYGYc1WY6t9d3d9SksR8keSaPZbFa6tqsGiH4xVxx8d2YyxSX7WG6yXEX3CmG54dPCxaapDw1XsjwCmfoqP7tbsAeqMVfKvqSAu4ndy/<0;1>/*,and_v(v:pk([3e15470d/48'/0'/0'/2']xpub6F2P6Pz5KLPgCc6pTBd2xxCunaSYWc8CdkL28W5z15pJrN3aCYY7mCUAkCMtqrgT2wdhAGgRnJxAkCCUpGKoXKxQ57yffEGmPwtYA3DEXwu/<4;2>/*),older(6)))#d666ke4x",

            # # LIANA_TAP_EXPANDING_MINISCRIPT_DESCRIPTOR
            "tr(xpub661MyMwAqRbcFHMDceyRcHhEfeDBXneBmbTnqujM6EumzeNcd8wrs3SHGzkETt7dDwqSCmDJx2rz6uKEddXRcYUWuAu6rkaj4L2QuVxqNUS/<0;1>/*,{and_v(v:multi_a(2,[55f8fc5d/48'/0'/0'/2']xpub6EKmKYGYc1WY6t9d3d9SksR8keSaPZbFa6tqsGiH4xVxx8d2YyxSX7WG6yXEX3CmG54dPCxaapDw1XsjwCmfoqP7tbsAeqMVfKvqSAu4ndy/<2;3>/*,[3e15470d/48'/0'/0'/2']xpub6F2P6Pz5KLPgCc6pTBd2xxCunaSYWc8CdkL28W5z15pJrN3aCYY7mCUAkCMtqrgT2wdhAGgRnJxAkCCUpGKoXKxQ57yffEGmPwtYA3DEXwu/<2;3>/*,[d3a80c8b/48'/0'/0'/2']xpub6FKYY6y3oVi7ihSCszFKRSeZj5SzrfSsUFXhKqjMV4iigrLhxwMX3mrjioNyLTZ5iD3u4wU9S3tyzpJGxhd5geaXoQ68jGz2M6dfh2zJrUv/<0;1>/*),older(65535)),multi_a(2,[55f8fc5d/48'/0'/0'/2']xpub6EKmKYGYc1WY6t9d3d9SksR8keSaPZbFa6tqsGiH4xVxx8d2YyxSX7WG6yXEX3CmG54dPCxaapDw1XsjwCmfoqP7tbsAeqMVfKvqSAu4ndy/<0;1>/*,[3e15470d/48'/0'/0'/2']xpub6F2P6Pz5KLPgCc6pTBd2xxCunaSYWc8CdkL28W5z15pJrN3aCYY7mCUAkCMtqrgT2wdhAGgRnJxAkCCUpGKoXKxQ57yffEGmPwtYA3DEXwu/<0;1>/*)})#uyj29ygt",

            # # UNSORTED_MULTISIG_DESCRIPTOR
            "wsh(multi(2,[3e15470d/48h/0h/0h/2h]xpub6F2P6Pz5KLPgCc6pTBd2xxCunaSYWc8CdkL28W5z15pJrN3aCYY7mCUAkCMtqrgT2wdhAGgRnJxAkCCUpGKoXKxQ57yffEGmPwtYA3DEXwu/<0;1>/*,[55f8fc5d/48h/0h/0h/2h]xpub6EKmKYGYc1WY6t9d3d9SksR8keSaPZbFa6tqsGiH4xVxx8d2YyxSX7WG6yXEX3CmG54dPCxaapDw1XsjwCmfoqP7tbsAeqMVfKvqSAu4ndy/<0;1>/*,[d3a80c8b/48h/0h/0h/2h]xpub6FKYY6y3oVi7ihSCszFKRSeZj5SzrfSsUFXhKqjMV4iigrLhxwMX3mrjioNyLTZ5iD3u4wU9S3tyzpJGxhd5geaXoQ68jGz2M6dfh2zJrUv/<0;1>/*))",

            # # UNRELATED_TAP_MINISCRIPT_DESCRIPTOR
            "tr(tpubD6NzVbkrYhZ4Y18xhod7E8V6Sy3YF36bge8HJb4ww1QgTrdkNvCEzcvUmFGQkTJA32gqr3j94iE8vsUzYpv8Pn29JezD9YiYnxgUREhN3QR/<0;1>/*,{and_v(v:multi_a(2,[1f280825/48'/1'/0'/2']tpubDEx7EkaqE8rG5NsCrijASmBjWiNv6teugndQCs4YN6JDS4hpJ3QtSC4ifPAcE7LQXtjRgB96trmEucoLbsiYYMuvLthymAhssZQpEPPb1pU/<2;3>/*,[e1efb2e7/48'/1'/0'/2']tpubDFhm1JYGdsR6Uv7SvXVd6JfjVkYimPDizEwwXRR9EhESpMhx3qL9nVjpfbtPRLzicWhYkMF4mn4AuZ4zYDjNMvuWSqugFBEJnYsMJurmbLM/<2;3>/*,[b32caab5/48'/1'/0'/2']tpubDEwY4xag4eQabW74PwS8BZb3aYy9mBzBffzBKqS74NjxzaDHodGGqfFLumwQGM5JYExNjs1mG3u8MaeEr94HNmxTaBPHERkoJXEcZ12aPdF/<0;1>/*),older(144)),multi_a(2,[1f280825/48'/1'/0'/2']tpubDEx7EkaqE8rG5NsCrijASmBjWiNv6teugndQCs4YN6JDS4hpJ3QtSC4ifPAcE7LQXtjRgB96trmEucoLbsiYYMuvLthymAhssZQpEPPb1pU/<0;1>/*,[e1efb2e7/48'/1'/0'/2']tpubDFhm1JYGdsR6Uv7SvXVd6JfjVkYimPDizEwwXRR9EhESpMhx3qL9nVjpfbtPRLzicWhYkMF4mn4AuZ4zYDjNMvuWSqugFBEJnYsMJurmbLM/<0;1>/*)})#u5clzmqy",

            # # UNRELATED_MINISCRIPT_DESCRIPTOR
            "wsh(or_d(multi(2,[1f280825/48'/1'/0'/2']tpubDEx7EkaqE8rG5NsCrijASmBjWiNv6teugndQCs4YN6JDS4hpJ3QtSC4ifPAcE7LQXtjRgB96trmEucoLbsiYYMuvLthymAhssZQpEPPb1pU/<0;1>/*,[e1efb2e7/48'/1'/0'/2']tpubDFhm1JYGdsR6Uv7SvXVd6JfjVkYimPDizEwwXRR9EhESpMhx3qL9nVjpfbtPRLzicWhYkMF4mn4AuZ4zYDjNMvuWSqugFBEJnYsMJurmbLM/<0;1>/*),and_v(v:thresh(2,pkh([1f280825/48'/1'/0'/2']tpubDEx7EkaqE8rG5NsCrijASmBjWiNv6teugndQCs4YN6JDS4hpJ3QtSC4ifPAcE7LQXtjRgB96trmEucoLbsiYYMuvLthymAhssZQpEPPb1pU/<2;3>/*),a:pkh([e1efb2e7/48'/1'/0'/2']tpubDFhm1JYGdsR6Uv7SvXVd6JfjVkYimPDizEwwXRR9EhESpMhx3qL9nVjpfbtPRLzicWhYkMF4mn4AuZ4zYDjNMvuWSqugFBEJnYsMJurmbLM/<2;3>/*),a:pkh([b32caab5/48'/1'/0'/2']tpubDEwY4xag4eQabW74PwS8BZb3aYy9mBzBffzBKqS74NjxzaDHodGGqfFLumwQGM5JYExNjs1mG3u8MaeEr94HNmxTaBPHERkoJXEcZ12aPdF/<0;1>/*)),older(144))))#tfk3syfj",

            # # UNAMBIGUOUS_MULTISIG_DESCRIPTOR
            "wsh(sortedmulti(2,[55f8fc5d/48h/0h/0h/2h]xpub6EKmKYGYc1WY6t9d3d9SksR8keSaPZbFa6tqsGiH4xVxx8d2YyxSX7WG6yXEX3CmG54dPCxaapDw1XsjwCmfoqP7tbsAeqMVfKvqSAu4ndy/<0;1>/*,[3e15470d/48h/0h/0h/2h]xpub6F2P6Pz5KLPgCc6pTBd2xxCunaSYWc8CdkL28W5z15pJrN3aCYY7mCUAkCMtqrgT2wdhAGgRnJxAkCCUpGKoXKxQ57yffEGmPwtYA3DEXwu/<0;1>/*,[d3a80c8b/48h/0h/0h/2h]xpub6FKYY6y3oVi7ihSCszFKRSeZj5SzrfSsUFXhKqjMV4iigrLhxwMX3mrjioNyLTZ5iD3u4wU9S3tyzpJGxhd5geaXoQ68jGz2M6dfh2zJrUv/<0;1>/*))",

            # # UNAMBIGUOUS_SINGLESIG_DESCRIPTOR
            "wpkh([55f8fc5d/84h/0h/0h]xpub6DPMTPxGMqdtzMwpqT1dDQaVdyaEppEm2qYSaJ7ANsuES7HkNzrXJst1Ed8D7NAnijUdgSDUFgph1oj5LKKAD5gyxWNhNP2AuDqaKYqzphA/<0;1>/*)",

            # # MULTIPLE BRANCHES UNAMBIGUOUS_SINGLESIG_DESCRIPTOR
            "wpkh([55f8fc5d/84h/0h/0h]xpub6DPMTPxGMqdtzMwpqT1dDQaVdyaEppEm2qYSaJ7ANsuES7HkNzrXJst1Ed8D7NAnijUdgSDUFgph1oj5LKKAD5gyxWNhNP2AuDqaKYqzphA/<0;1;4;2;0;5>/*)",

            # # UR_BYTES_MULTISIG_DESCRIPTOR
            "wsh(sortedmulti(2,[55f8fc5d/48h/0h/0h/2h]xpub6EKmKYGYc1WY6t9d3d9SksR8keSaPZbFa6tqsGiH4xVxx8d2YyxSX7WG6yXEX3CmG54dPCxaapDw1XsjwCmfoqP7tbsAeqMVfKvqSAu4ndy/0/*,[3e15470d/48h/0h/0h/2h]xpub6F2P6Pz5KLPgCc6pTBd2xxCunaSYWc8CdkL28W5z15pJrN3aCYY7mCUAkCMtqrgT2wdhAGgRnJxAkCCUpGKoXKxQ57yffEGmPwtYA3DEXwu/0/*,[d3a80c8b/48h/0h/0h/2h]xpub6FKYY6y3oVi7ihSCszFKRSeZj5SzrfSsUFXhKqjMV4iigrLhxwMX3mrjioNyLTZ5iD3u4wU9S3tyzpJGxhd5geaXoQ68jGz2M6dfh2zJrUv/0/*))",

            # # MULTIPLE BRANCHES UR_BYTES_MULTISIG_DESCRIPTOR
            "wsh(sortedmulti(2,[55f8fc5d/48h/0h/0h/2h]xpub6EKmKYGYc1WY6t9d3d9SksR8keSaPZbFa6tqsGiH4xVxx8d2YyxSX7WG6yXEX3CmG54dPCxaapDw1XsjwCmfoqP7tbsAeqMVfKvqSAu4ndy/0/2/4/1/0/*,[3e15470d/48h/0h/0h/2h]xpub6F2P6Pz5KLPgCc6pTBd2xxCunaSYWc8CdkL28W5z15pJrN3aCYY7mCUAkCMtqrgT2wdhAGgRnJxAkCCUpGKoXKxQ57yffEGmPwtYA3DEXwu/0/*,[d3a80c8b/48h/0h/0h/2h]xpub6FKYY6y3oVi7ihSCszFKRSeZj5SzrfSsUFXhKqjMV4iigrLhxwMX3mrjioNyLTZ5iD3u4wU9S3tyzpJGxhd5geaXoQ68jGz2M6dfh2zJrUv/0/1/*))",

            # # UR_OUTPUT_MULTISIG_DESCRIPTOR
            "wsh(multi(1,xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/1/0/*,xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH/0/0/*))",

            # # MULTIPLE BRANCHES UR_OUTPUT_MULTISIG_DESCRIPTOR
            "wsh(multi(1,xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/1/0/2/1/0/2/1/1/*,xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH/0/0/1/1/*))",

            # # BLUEWALLET_MULTISIG_DESCRIPTOR
            "wsh(sortedmulti(2,[55f8fc5d/48h/0h/0h/2h]xpub6EKmKYGYc1WY6t9d3d9SksR8keSaPZbFa6tqsGiH4xVxx8d2YyxSX7WG6yXEX3CmG54dPCxaapDw1XsjwCmfoqP7tbsAeqMVfKvqSAu4ndy,[3e15470d/48h/0h/0h/2h]xpub6F2P6Pz5KLPgCc6pTBd2xxCunaSYWc8CdkL28W5z15pJrN3aCYY7mCUAkCMtqrgT2wdhAGgRnJxAkCCUpGKoXKxQ57yffEGmPwtYA3DEXwu,[d3a80c8b/48h/0h/0h/2h]xpub6FKYY6y3oVi7ihSCszFKRSeZj5SzrfSsUFXhKqjMV4iigrLhxwMX3mrjioNyLTZ5iD3u4wU9S3tyzpJGxhd5geaXoQ68jGz2M6dfh2zJrUv))",

            # # SPECTER_SINGLESIG_DESCRIPTOR
            "wpkh([55f8fc5d/84h/0h/0h]xpub6DPMTPxGMqdtzMwpqT1dDQaVdyaEppEm2qYSaJ7ANsuES7HkNzrXJst1Ed8D7NAnijUdgSDUFgph1oj5LKKAD5gyxWNhNP2AuDqaKYqzphA/0/*)",

            # # SPECTER_MULTISIG_DESCRIPTOR
            "wsh(sortedmulti(2,[55f8fc5d/48h/0h/0h/2h]xpub6EKmKYGYc1WY6t9d3d9SksR8keSaPZbFa6tqsGiH4xVxx8d2YyxSX7WG6yXEX3CmG54dPCxaapDw1XsjwCmfoqP7tbsAeqMVfKvqSAu4ndy/0/*,[3e15470d/48h/0h/0h/2h]xpub6F2P6Pz5KLPgCc6pTBd2xxCunaSYWc8CdkL28W5z15pJrN3aCYY7mCUAkCMtqrgT2wdhAGgRnJxAkCCUpGKoXKxQ57yffEGmPwtYA3DEXwu/0/*,[d3a80c8b/48h/0h/0h/2h]xpub6FKYY6y3oVi7ihSCszFKRSeZj5SzrfSsUFXhKqjMV4iigrLhxwMX3mrjioNyLTZ5iD3u4wU9S3tyzpJGxhd5geaXoQ68jGz2M6dfh2zJrUv/0/*))",

            # # liana miniscript primary tapkey anytime, else 1of2 after 3 confirmations recovery taproot
            "tr([d63dc4a7/48'/1'/0'/2']tpubDEXCvh2aPYzMz2xfgsh9ZM6dQZxioYfCafUgw16keqschYbED4VeS46Qhr7EoonDHNr9dSsKPEGeRP5WRzDGdY3aazneR7wKmtDVNTf6qic/<0;1>/*,and_v(v:multi_a(1,[c98cbe58/48'/1'/0'/2']tpubDFXZ3rcRyvU6AvNrb4kRQFomJbtCTCyMX9jDJmfN5XfHLEAZq7a8h3CrYDZYtdexk6XWfT5DB8PYgySWA5GSdyWdzWwveQcbrzvVQw3u7bV/<0;1>/*,[9590b69a/48'/1'/0'/2']tpubDEgtrNHQ68KvQPABjV4Ah39MpUH6aniH8gbHKygJSwNwbsQpnzPJMcssdqjwPtNshjAj8nP35iZisEFchFdZtPG4rXi7FW35dsCtQSj93Qv/<0;1>/*),older(3)))#9550ke77",

            # # liana miniscript wsh single primary key anytime, else a secondary key after 6 confirmations
            "wsh(or_d(pk([d63dc4a7/48'/1'/0'/2']tpubDEXCvh2aPYzMz2xfgsh9ZM6dQZxioYfCafUgw16keqschYbED4VeS46Qhr7EoonDHNr9dSsKPEGeRP5WRzDGdY3aazneR7wKmtDVNTf6qic/<0;1>/*),and_v(v:pkh([c98cbe58/48'/1'/0'/2']tpubDFXZ3rcRyvU6AvNrb4kRQFomJbtCTCyMX9jDJmfN5XfHLEAZq7a8h3CrYDZYtdexk6XWfT5DB8PYgySWA5GSdyWdzWwveQcbrzvVQw3u7bV/<0;1>/*),older(6))))#szdmyf2d",

            # # liana expanding multisig taproot w/ NUMS tapkey and 2 taproot paths, primary 2of2 anytime else 2of3 after 36 confirmations.
            "tr(tpubD6NzVbkrYhZ4X6BRkDMxFyZxfUCQdjpK27dNgqwDqsQ2PUbMmjjPPFxfcTJiGEjeNz2zLbZ1PRmgCAzXn4pE6tEuQPScXyUbuAgdcec6pMN/<0;1>/*,{and_v(v:multi_a(2,[07fd816d/48'/1'/0'/2']tpubDDvFWduSiwhW7hUbL1oMyUfcNgeSyZgHbooe1WjHyRaXYH3uUjm1xdxWXAGbQFn8QGScDg4b4a6WMGNiEAq2uQdmPDhDKPE5Dr8DX24mwd5/<2;3>/*,[da855a1f/48'/1'/0'/2']tpubDEHRt73d4guqR5BLGQud4XMW8vDCGHUj54qDTFtsdFstF6PAYx1oAy3jfKg1PffqLUWuSsXmnetKeTJFKfKLXeJR97yUuqvvojnoBcUDHg5/<2;3>/*,[cdef7cd9/48'/1'/0'/2']tpubDEzdWp7365AFAExeUsHiwRmkZN5it3sSAZsd6GKUXvUiJBytXnZrRKMAt9UgCkWB2mP3K9WujLuTjrRLBn51Y18pMVyg2v18un4ivqWSAk2/<0;1>/*),older(36)),multi_a(2,[07fd816d/48'/1'/0'/2']tpubDDvFWduSiwhW7hUbL1oMyUfcNgeSyZgHbooe1WjHyRaXYH3uUjm1xdxWXAGbQFn8QGScDg4b4a6WMGNiEAq2uQdmPDhDKPE5Dr8DX24mwd5/<0;1>/*,[da855a1f/48'/1'/0'/2']tpubDEHRt73d4guqR5BLGQud4XMW8vDCGHUj54qDTFtsdFstF6PAYx1oAy3jfKg1PffqLUWuSsXmnetKeTJFKfKLXeJR97yUuqvvojnoBcUDHg5/<0;1>/*)})#tvh3u2lu"
        ]

        for d in keys:
            Descriptor.from_string(d)

        # invalid
        keys = [
            # # LIANA_MINISCRIPT_DESCRIPTOR
            "wsh(or_d(pk([55f8fc5d/48'/0'/0'/2']xpub6EKmKYGYc1WY6t9d3d9SksR8keSaPZbFa6tqsGiH4xVxx8d2YyxSX7WG6yXEX3CmG54dPCxaapDw1XsjwCmfoqP7tbsAeqMVfKvqSAu4ndy/<0;1;2>/*),and_v(v:pkh([3e15470d/48'/0'/0'/2']xpub6F2P6Pz5KLPgCc6pTBd2xxCunaSYWc8CdkL28W5z15pJrN3aCYY7mCUAkCMtqrgT2wdhAGgRnJxAkCCUpGKoXKxQ57yffEGmPwtYA3DEXwu/<0;1>/*),older(6))))#x09nw3rv",

            # # UNRELATED_MINISCRIPT_DESCRIPTOR
            "wsh(or_d(multi(2,[1f280825/48'/1'/0'/2']tpubDEx7EkaqE8rG5NsCrijASmBjWiNv6teugndQCs4YN6JDS4hpJ3QtSC4ifPAcE7LQXtjRgB96trmEucoLbsiYYMuvLthymAhssZQpEPPb1pU/<0;1>/*,[e1efb2e7/48'/1'/0'/2']tpubDFhm1JYGdsR6Uv7SvXVd6JfjVkYimPDizEwwXRR9EhESpMhx3qL9nVjpfbtPRLzicWhYkMF4mn4AuZ4zYDjNMvuWSqugFBEJnYsMJurmbLM/<0;1>/*),and_v(v:thresh(2,pkh([1f280825/48'/1'/0'/2']tpubDEx7EkaqE8rG5NsCrijASmBjWiNv6teugndQCs4YN6JDS4hpJ3QtSC4ifPAcE7LQXtjRgB96trmEucoLbsiYYMuvLthymAhssZQpEPPb1pU/<2;3>/*),a:pkh([e1efb2e7/48'/1'/0'/2']tpubDFhm1JYGdsR6Uv7SvXVd6JfjVkYimPDizEwwXRR9EhESpMhx3qL9nVjpfbtPRLzicWhYkMF4mn4AuZ4zYDjNMvuWSqugFBEJnYsMJurmbLM/<2;3>/*),a:pkh([b32caab5/48'/1'/0'/2']tpubDEwY4xag4eQabW74PwS8BZb3aYy9mBzBffzBKqS74NjxzaDHodGGqfFLumwQGM5JYExNjs1mG3u8MaeEr94HNmxTaBPHERkoJXEcZ12aPdF/<0;1;2>/*)),older(144))))#tfk3syfj",

            # # liana miniscript wsh single primary key anytime, else a secondary key after 6 confirmations
            "wsh(or_d(pk([d63dc4a7/48'/1'/0'/2']tpubDEXCvh2aPYzMz2xfgsh9ZM6dQZxioYfCafUgw16keqschYbED4VeS46Qhr7EoonDHNr9dSsKPEGeRP5WRzDGdY3aazneR7wKmtDVNTf6qic/<0;1>/*),and_v(v:pkh([c98cbe58/48'/1'/0'/2']tpubDFXZ3rcRyvU6AvNrb4kRQFomJbtCTCyMX9jDJmfN5XfHLEAZq7a8h3CrYDZYtdexk6XWfT5DB8PYgySWA5GSdyWdzWwveQcbrzvVQw3u7bV/*),older(6))))#szdmyf2d",
        ]
        for d in keys:
            with self.assertRaises(DescriptorError):
                Descriptor.from_string(d)

        # other invalid
        keys = [
            "[12345678/44h/12]xpub6BwcvdstHTJtLpp1WxUiQCYERWSB66XY5JrCpw71GAJxcJ6s2AiUoEK4Nzt6UDaTmanUiSe6TY2RoFturKNLXeWBhwBF6WBNghr8cr7qnjk/<0;1>/*",
            "03e7d285b4817f83f724cd29394da75dfc84fe639ed147a944e7e6064703b14130",
        ]
        d = "sh(or_b(pk(%s),s:pk(%s)))" % tuple(keys)
        with self.assertRaises(DescriptorError):
            Descriptor.from_string(d)

    def test_wpkh_uncompressed_key(self):
        U = "04c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee51ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a"
        C = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
        # uncompressed keys are not allowed in wpkh() and sh(wpkh())
        for d in ["wpkh(%s)", "sh(wpkh(%s))"]:
            self.assertRaises(DescriptorError, Descriptor.from_string, d % U)
            Descriptor.from_string(d % C)
        # wsh() is segwit v0 too, miniscript included
        for d in ["wsh(pk(%s))", "sh(wsh(pk(%s)))", "wsh(multi(1,%s))"]:
            self.assertRaises(DescriptorError, Descriptor.from_string, d % U)
            Descriptor.from_string(d % C)
        # but are fine for legacy scripts
        for d in ["pkh(%s)", "sh(pk(%s))"]:
            Descriptor.from_string(d % U)

    def test_tr_uncompressed_key(self):
        U = (
            "04c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee51ae"
            "168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a"
        )
        UWIF = "5HpjE2Hs7vjU4SN3YyPQCdhzCu92WoEeuE6PWNuiPyTu3ESGnzn"
        C = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        X = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        # BIP 386: uncompressed keys are not allowed in tr()
        for d in [
            "tr(%s)" % U,
            "tr(%s)" % UWIF,
            "tr(%s,pk(%s))" % (C, U),
            "tr(%s,multi_a(1,%s))" % (C, U),
            "tr(%s,{pk(%s),pk(%s)})" % (C, C, U),
            "tr(%s,{pk(%s),{pk(%s),multi_a(1,%s)}})" % (C, C, C, U),
        ]:
            self.assertRaises(DescriptorError, Descriptor.from_string, d)

        # direct construction with uncompressed key must also fail
        ukey = Key(ec.PublicKey.parse(unhexlify(U)))
        self.assertRaises(DescriptorError, Descriptor, key=ukey, taproot=True)

        # compressed and x-only keys are valid
        for d in [
            "tr(%s)" % C,
            "tr(%s)" % X,
            "tr(%s,pk(%s))" % (C, C),
            "tr(%s,multi_a(1,%s))" % (C, C),
            "tr(%s,{pk(%s),pk(%s)})" % (C, C, X),
        ]:
            Descriptor.from_string(d)

    def test_taproot_remains_false_for_uncompressed_key_misused_in_tr_descriptor(self):
        U = (
            "04c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee51ae"
            "168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a"
        )
        ukey = Key(ec.PublicKey.parse(unhexlify(U)))
        self.assertRaises(DescriptorError, Descriptor, key=ukey, taproot=True)
        self.assertFalse(ukey.taproot)
        # same for an uncompressed key in a taptree leaf
        leaf = Miniscript.from_string("pk(%s)" % U)
        self.assertRaises(DescriptorError, TapTree, TapLeaf(leaf))
        self.assertFalse(leaf.keys[0].taproot)

    def test_taproot_remains_false_for_keys_processed_before_tr_descriptor_exception(self):
        C = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        U = (
            "04c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee51ae"
            "168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a"
        )
        leaf = Miniscript.from_string("and_v(v:pk(%s),pk(%s))" % (C, U))
        self.assertRaises(DescriptorError, TapTree, TapLeaf(leaf))
        self.assertFalse(leaf.keys[0].taproot)
        multi = Miniscript.from_string("multi(1,%s,%s)" % (C, U))
        multi.keys[0].taproot = True
        self.assertRaises(DescriptorError, Descriptor, miniscript=multi)
        self.assertTrue(multi.keys[0].taproot)

    def test_older_takes_only_positive_bip68_locks(self):
        """older(n) takes a positive block count or a positive time count.

        With the disable flag (bit 31) clear, BIP 68 interprets only the
        type flag (bit 22) and the low 16 bits, so older(65536) imposes no
        relative delay. A time lock of zero (0x400000) has no ignored bits, but is
        refused as well: that is embit's own policy, not a BIP 68 rule.
        """
        key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        xonly = key[2:]

        def verify_taproot_leaf(fragment):
            desc = Descriptor.from_string(
                "tr(%s,and_v(v:pk(%s),%s))" % (xonly, xonly, fragment)
            )
            desc.taptree.tree.miniscript.verify()

        def parse_all(fragment):
            Miniscript.from_string(fragment).verify()
            Descriptor.from_string("wsh(and_v(v:pk(%s),%s))" % (key, fragment))
            verify_taproot_leaf(fragment)

        def refused(fragment):
            with self.assertRaises(MiniscriptError):
                Miniscript.from_string(fragment).verify()
            with self.assertRaises(MiniscriptError):
                Descriptor.from_string("wsh(and_v(v:pk(%s),%s))" % (key, fragment))
            with self.assertRaises(MiniscriptError):
                verify_taproot_leaf(fragment)

        for n in (
            1,
            65535,  # most blocks
            0x400001,  # 512 seconds
            0x40FFFF,  # most time
        ):
            parse_all("older(%d)" % n)
        for n in (
            0,
            0x10000,  # no delay, bit 16 ignored
            0x10001,  # 1 block, bit 16 ignored
            0x3FFFFF,  # 65535 blocks, bits 16 to 21 ignored
            0x400000,  # zero time: refused by policy
            0x410000,  # zero time, bit 16 ignored
            0x800001,  # 1 block, bit 23 ignored
            0xC00001,  # 512 seconds, bit 23 ignored
            0x7FFFFFFF,
            0x80000000,  # disable flag
        ):
            refused("older(%d)" % n)
        # after() reads n as an absolute height or time and keeps its range
        for n in (1, 0x10000, 500000000, 0x7FFFFFFF):
            parse_all("after(%d)" % n)
        for n in (0, 0x80000000):
            refused("after(%d)" % n)
        self.assertEqual(Miniscript.from_string("older(1)").compile(), b"\x51\xb2")
        self.assertEqual(Miniscript.from_string("after(1)").compile(), b"\x51\xb1")

    def test_keys(self):
        keys = [
            "[f45912ab/44h/12/32h]xpub6F6wWxm8F64iBHNhyaoh3QKCuuMUY5pfPPr1H1WuZXUXeXtZ21qjFN5ykaqnLL1jtPEFB9d94CyZrcYWKVdSiJKQ6mLGEB5sfrGFBpg6wgA",
            "[f45912ab/44h/12/32h]02edfc1d6088f9b6470ed4550d8bf2326ebebc0464a7f78581fa7283fc54edecf0",
            "02edfc1d6088f9b6470ed4550d8bf2326ebebc0464a7f78581fa7283fc54edecf0",
            "[f45912ab/44h/12/32h]xpub6F6wWxm8F64iBHNhyaoh3QKCuuMUY5pfPPr1H1WuZXUXeXtZ21qjFN5ykaqnLL1jtPEFB9d94CyZrcYWKVdSiJKQ6mLGEB5sfrGFBpg6wgA/0/*",
            "[f45912ab/44h/12/32h]xprvA1BtcqnJTKdjRQJ4K2874WTDyPCvgT7bCte7cXi4XrZ5csfoVqgWAL61U9dSf3xE9GUDrFL6RnxPRGvHMn85MHbuKSHDp4vqmJ7PK1Eewug/<0;1>/*",
            "[f45912ab/44h/12/32h]xpub6F6wWxm8F64iBHNhyaoh3QKCuuMUY5pfPPr1H1WuZXUXeXtZ21qjFN5ykaqnLL1jtPEFB9d94CyZrcYWKVdSiJKQ6mLGEB5sfrGFBpg6wgA/0/56/*/<1;5>/54",
            "KwF4aJaqLFBUyGpJqWWGBPJkDSXnEVwheaFNz5UEWqFPd43exAMB",
            "[f45912ab/44h/12/32h]KwF4aJaqLFBUyGpJqWWGBPJkDSXnEVwheaFNz5UEWqFPd43exAMB",
            "[f45912ab/44h/12/32h]xprvA1BtcqnJTKdjRQJ4K2874WTDyPCvgT7bCte7cXi4XrZ5csfoVqgWAL61U9dSf3xE9GUDrFL6RnxPRGvHMn85MHbuKSHDp4vqmJ7PK1Eewug/<0h;1>/34h/*",
            # keyhash
            "a2edfc1d6088f9b6470ed4550d8bf2326ebebc04",
            "[f45912ab/44h/12/32h]a2edfc1d6088f9b6470ed4550d8bf2326ebebc04",
        ]
        for k in keys:
            kk = KeyHash.from_string(k)
            self.assertEqual(str(kk), k)
            if kk.can_derive:
                kkk = kk.derive(88)
                self.assertFalse(kkk.can_derive)

    def test_branch_compatibility(self):
        keys = [
            "[f45912ab/44h/12/32h]xpub6F6wWxm8F64iBHNhyaoh3QKCuuMUY5pfPPr1H1WuZXUXeXtZ21qjFN5ykaqnLL1jtPEFB9d94CyZrcYWKVdSiJKQ6mLGEB5sfrGFBpg6wgA/<0>/*",
            "[f45912ab/44h/12/32h]xprvA1BtcqnJTKdjRQJ4K2874WTDyPCvgT7bCte7cXi4XrZ5csfoVqgWAL61U9dSf3xE9GUDrFL6RnxPRGvHMn85MHbuKSHDp4vqmJ7PK1Eewug/<0;1>/*",
            "[f45912ab/44h/12/32h]xpub6F6wWxm8F64iBHNhyaoh3QKCuuMUY5pfPPr1H1WuZXUXeXtZ21qjFN5ykaqnLL1jtPEFB9d94CyZrcYWKVdSiJKQ6mLGEB5sfrGFBpg6wgA/0/56/*/<1;5>/54",
            "[f45912ab/44h/12/32h]xprvA1BtcqnJTKdjRQJ4K2874WTDyPCvgT7bCte7cXi4XrZ5csfoVqgWAL61U9dSf3xE9GUDrFL6RnxPRGvHMn85MHbuKSHDp4vqmJ7PK1Eewug/<0h;1>/34h/*",
        ]
        for k in keys:
            kk = Key.from_string(
                k.replace("<", "{").replace(">", "}").replace(";", ",")
            )
            self.assertEqual(str(kk), k)
            if kk.can_derive:
                kkk = kk.derive(88)
                self.assertFalse(kkk.can_derive)

    def test_branch_mixing(self):
        keys = [
            "[f45912ab/44h/12/32h]xpub6F6wWxm8F64iBHNhyaoh3QKCuuMUY5pfPPr1H1WuZXUXeXtZ21qjFN5ykaqnLL1jtPEFB9d94CyZrcYWKVdSiJKQ6mLGEB5sfrGFBpg6wgA/<0}/*",
            "[f45912ab/44h/12/32h]xprvA1BtcqnJTKdjRQJ4K2874WTDyPCvgT7bCte7cXi4XrZ5csfoVqgWAL61U9dSf3xE9GUDrFL6RnxPRGvHMn85MHbuKSHDp4vqmJ7PK1Eewug/{0;1}/*",
            "[f45912ab/44h/12/32h]xpub6F6wWxm8F64iBHNhyaoh3QKCuuMUY5pfPPr1H1WuZXUXeXtZ21qjFN5ykaqnLL1jtPEFB9d94CyZrcYWKVdSiJKQ6mLGEB5sfrGFBpg6wgA/0/56/*/<1,5>/54",
            "[f45912ab/44h/12/32h]xprvA1BtcqnJTKdjRQJ4K2874WTDyPCvgT7bCte7cXi4XrZ5csfoVqgWAL61U9dSf3xE9GUDrFL6RnxPRGvHMn85MHbuKSHDp4vqmJ7PK1Eewug/<*;1>/34h/*",
        ]
        for k in keys:
            try:
                Key.from_string(k)
                print(k)
            except:
                pass
            self.assertRaises(Exception, Key.from_string, k)

    def test_miniscript_compat(self):
        """Test we can parse Miniscript Descriptors created by other implementations"""
        generalistic_descs = [
            "wsh(thresh(1,pk(xpub6BaZSKgpaVvibu2k78QsqeDWXp92xLHZxiu1WoqLB9hKhsBf3miBUDX7PJLgSPvkj66ThVHTqdnbXpeu8crXFmDUd4HeM4s4miQS2xsv3Qb/*)))#cwycq5xu",
            "wsh(multi(2,xpub6AHA9hZDN11k2ijHMeS5QqHx2KP9aMBRhTDqANMnwVtdyw2TDYRmF8PjpvwUFcL1Et8Hj59S3gTSMcUQ5gAqTz3Wd8EsMTmF3DChhqPQBnU/*,xpub6AaffFGfH6WXfm6pwWzmUMuECQnoLeB3agMKaLyEBZ5ZVfwtnS5VJKqXBt8o5ooCWVy2H87GsZshp7DeKE25eWLyd1Ccuh2ZubQUkgpiVux/*))#n3cj9mhy",
            "wsh(andor(thresh(1,pk(xpub6BaZSKgpaVvibu2k78QsqeDWXp92xLHZxiu1WoqLB9hKhsBf3miBUDX7PJLgSPvkj66ThVHTqdnbXpeu8crXFmDUd4HeM4s4miQS2xsv3Qb/*)),and_v(v:multi(2,03b506a1dbe57b4bf48c95e0c7d417b87dd3b4349d290d2e7e9ba72c912652d80a,0295e7f5d12a2061f1fd2286cefec592dff656a19f55f4f01305d6aa56630880ce),older(6)),thresh(2,pkh(xpub6AHA9hZDN11k2ijHMeS5QqHx2KP9aMBRhTDqANMnwVtdyw2TDYRmF8PjpvwUFcL1Et8Hj59S3gTSMcUQ5gAqTz3Wd8EsMTmF3DChhqPQBnU/*),a:pkh(xpub6AaffFGfH6WXfm6pwWzmUMuECQnoLeB3agMKaLyEBZ5ZVfwtnS5VJKqXBt8o5ooCWVy2H87GsZshp7DeKE25eWLyd1Ccuh2ZubQUkgpiVux/*))))#76jsyzdg",
            "wsh(or_d(pk([40259ab7/48'/1'/0'/2']tpubDFcY6nTiMAWBd5d2bS8JZvjcaLjC6GE6XnPAJAPUkVj5wa5Pyb4gumx1ZWvnXQ8tmorCmpAyai69K9hD2mGQUeNkuXfjztsfqnE5FMk1CCh/<0;1>/*),and_v(v:pkh([842a626e/48'/1'/0'/2']tpubDENBboujRvpkS8SgZsrpqG2BCUBoaAc4c57jHFe1NwKAtfVjDZDUadQKYv4pkAEF2afPv6TtQ2BoYFJAPLbuKpL1usiySERZekGo4JmnWhh/<0;1>/*),older(65535))))#deguz53x",
            "wsh(or_d(pk([40259ab7/48h/1h/0h/2h]tpubDFcY6nTiMAWBd5d2bS8JZvjcaLjC6GE6XnPAJAPUkVj5wa5Pyb4gumx1ZWvnXQ8tmorCmpAyai69K9hD2mGQUeNkuXfjztsfqnE5FMk1CCh/<0;1>/*),and_v(v:pkh([842a626e/48H/1H/0H/2H]tpubDENBboujRvpkS8SgZsrpqG2BCUBoaAc4c57jHFe1NwKAtfVjDZDUadQKYv4pkAEF2afPv6TtQ2BoYFJAPLbuKpL1usiySERZekGo4JmnWhh/<0;1>/*),older(65535))))#0c289srf",
            "wsh(and_v(v:0,and_v(v:pk([40259ab7/48h/1h/0h/2h]tpubDFcY6nTiMAWBd5d2bS8JZvjcaLjC6GE6XnPAJAPUkVj5wa5Pyb4gumx1ZWvnXQ8tmorCmpAyai69K9hD2mGQUeNkuXfjztsfqnE5FMk1CCh/<0;1>/*),pk([40259ab7/48h/1h/0h/2h]tpubDFcY6nTiMAWBd5d2bS8JZvjcaLjC6GE6XnPAJAPUkVj5wa5Pyb4gumx1ZWvnXQ8tmorCmpAyai69K9hD2mGQUeNkuXfjztsfqnE5FMk1CCh/<0;1>/*))))",
            "wsh(and_v(v:0,and_v(v:0,0)))",
        ]

        for desc in generalistic_descs:
            desc = Descriptor.from_string(desc)
            desc.derive(0, 0).address(network=NETWORKS["main"])

    def test_invalid_miniscript(self):
        """Ensure an error is raised when parsing invalid miniscript"""
        invalid_descs = [
            "wsh(ttvtvtvtvtvtvtv:after(230775))",
        ]
        for desc in invalid_descs:
            self.assertRaises(MiniscriptError, Descriptor.from_string, desc)

    def test_andor_requires_dissatisfiable_unit_left_child(self):
        key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        for template in ("andor(%s,1,0)", "and_n(%s,1)"):
            for left in (
                "1",
                "or_i(1,1)",
                "or_i(0,older(10))",
                "dv:older(1)",
                "older(10)",
            ):
                source = template % left
                fragment = Miniscript.from_string(source)
                with self.assertRaises(MiniscriptError):
                    fragment.verify()
                with self.assertRaises(MiniscriptError):
                    Descriptor.from_string("wsh(%s)" % source)
            for left in ("0", "pk(%s)" % key):
                source = template % left
                fragment = Miniscript.from_string(source)
                fragment.verify()
                if left == "0":
                    # Type-valid but unsatisfiable: Core rejects these as
                    # descriptors. Until sanity checks (#144), only assert
                    # verify(); pk() still covers descriptor parsing.
                    continue
                self.assertEqual(
                    Descriptor.from_string("wsh(%s)" % source).miniscript.compile(),
                    fragment.compile(),
                )

    def test_len(self):
        """Checks that len(miniscript) returns correct length"""
        for op in OPERATORS:
            nargs = op.NARGS
            if nargs is None:
                nargs = 3
            try:  # multi_a will raise if taproot is False, so we try both
                o = op(*[Number(55) for i in range(nargs)])
            except MiniscriptError:
                o = op(*[Number(55) for i in range(nargs)], taproot=True)
            self.assertEqual(len(o), len(o.compile()))
        for wr in WRAPPERS:
            w = wr(o)
            self.assertEqual(len(w), len(w.compile()))

    def test_singlesig(self):
        key = ec.PrivateKey(bytes([1] * 32)).to_public()
        cases = [
            # desc, scriptpubkey_type, is_legacy, is_wrapped, is_segwit, is_taproot
            ("pkh(%s)" % key, "p2pkh", True, False, False, False),
            ("sh(wpkh(%s))" % key, "p2sh-p2wpkh", False, True, True, False),
            ("wpkh(%s)" % key, "p2wpkh", False, False, True, False),
            ("tr(%s)" % key, "p2tr", False, False, True, True),
        ]

        for dstr, spk_type, is_legacy, is_wrapped, is_segwit, is_taproot in cases:
            d = Descriptor.from_string(dstr)
            self.assertEqual(d.scriptpubkey_type(), spk_type, msg=dstr)
            self.assertEqual(d.is_legacy, is_legacy, msg=dstr)
            self.assertEqual(d.is_wrapped, is_wrapped, msg=dstr)
            self.assertEqual(d.is_segwit, is_segwit, msg=dstr)
            self.assertEqual(d.is_taproot, is_taproot, msg=dstr)

        # test if a arbitrary pubkey index (let's say 3) for p2sh-p2wpkh is
        # owned by the current descriptor.
        acc = _account(1, "m/49h/1h/0h")
        d = Descriptor.from_string("sh(wpkh(%s/<0;1>/*))" % acc)
        self.assertTrue(d.owns(_scope(d, 3, branch_index=1)))

        # same key and path under another script type should not be owned
        # by original descriptor
        for other in ("pkh(%s/<0;1>/*)", "wpkh(%s/<0;1>/*)"):
            other_d = Descriptor.from_string(other % acc)
            self.assertFalse(d.owns(_scope(other_d, 3, branch_index=1)), msg=other)

        # another account is not owned too
        other_d = Descriptor.from_string(
            "sh(wpkh(%s/<0;1>/*))" % _account(2, "m/49h/1h/0h")
        )
        self.assertFalse(d.owns(_scope(other_d, 3, branch_index=1)))

    def test_multisig(self):
        keys = tuple([ec.PrivateKey(bytes([i + 1] * 32)).to_public() for i in range(4)])
        descriptors = [
            # descriptor, is_basic_multisig, is_sorted, num_branches, scriptpubkey_type
            ("sh(multi(1,%s,%s))" % keys[:2], True, False, 1, "p2sh"),
            ("sh(sortedmulti(2,%s,%s,%s))" % keys[:3], True, True, 1, "p2sh"),
            ("sh(wsh(multi(2,%s,%s,%s)))" % keys[:3], True, False, 1, "p2sh-p2wsh"),
            (
                "sh(wsh(sortedmulti(2,%s,%s,%s)))" % keys[:3],
                True,
                True,
                1,
                "p2sh-p2wsh",
            ),
            (
                "sh(wsh(c:andor(multi(1,%s,%s),pk_k(%s),pk_k(%s))))" % keys,
                False,
                False,
                1,
                "p2sh-p2wsh",
            ),
            (
                "wsh(c:andor(multi(1,%s,%s),pk_k(%s),pk_k(%s)))" % keys,
                False,
                False,
                1,
                "p2wsh",
            ),
            ("wsh(multi(2,%s,%s,%s,%s))" % keys, True, False, 1, "p2wsh"),
            ("wsh(sortedmulti(2,%s,%s,%s,%s))" % keys, True, True, 1, "p2wsh"),
            ("tr(%s,multi_a(2,%s,%s,%s))" % keys, False, False, 1, "p2tr"),
            ("tr(%s,sortedmulti_a(2,%s,%s,%s))" % keys, False, False, 1, "p2tr"),
        ]
        for dstr, is_basic, is_sorted, n_branches, script_type in descriptors:
            d = Descriptor.from_string(dstr)
            self.assertEqual(d.scriptpubkey_type(), script_type, msg=dstr)
            self.assertEqual(d.is_basic_multisig, is_basic, msg=dstr)
            self.assertEqual(d.is_sorted, is_sorted, msg=dstr)
            self.assertEqual(d.num_branches, n_branches, msg=dstr)

        # p2sh and p2sh-p2wsh owns() 2-of-3 accounts tests
        # (BIP45 and BIP48/1h paths)
        templates = (
            "sh(sortedmulti(2,%s,%s,%s))",
            "sh(wsh(sortedmulti(2,%s,%s,%s)))",
            "wsh(sortedmulti(2,%s,%s,%s))",
        )
        for tpl, path in zip(templates, ("m/45h", "m/48h/1h/0h/1h", "m/48h/1h/0h/2h")):
            cosigners = tuple(_account(i, path) + "/<0;1>/*" for i in (1, 2, 3))
            d = Descriptor.from_string(tpl % cosigners)
            self.assertTrue(d.owns(_scope(d, 5, branch_index=1)), msg=tpl)
            for other in templates:
                if other == tpl:
                    continue
                other_d = Descriptor.from_string(other % cosigners)
                scope = _scope(other_d, 5, branch_index=1)
                self.assertFalse(d.owns(scope), msg="%s owns %s" % (tpl, other))

    def test_owns_scope_scripts(self):
        singlesig = _account(1, "m/49h/1h/0h")
        cosigners = tuple(_account(i, "m/48h/1h/0h/1h") for i in (1, 2, 3))
        nested = [
            Descriptor.from_string("sh(wpkh(%s/<0;1>/*))" % singlesig),
            Descriptor.from_string(
                "sh(wsh(sortedmulti(2,%s/<0;1>/*,%s/<0;1>/*,%s/<0;1>/*)))" % cosigners
            ),
        ]
        descriptors = nested + [
            Descriptor.from_string("pkh(%s/<0;1>/*)" % singlesig),
            Descriptor.from_string("wpkh(%s/<0;1>/*)" % singlesig),
            Descriptor.from_string(
                "wsh(sortedmulti(2,%s/<0;1>/*,%s/<0;1>/*,%s/<0;1>/*))" % cosigners
            ),
            Descriptor.from_string(
                "sh(sortedmulti(2,%s/<0;1>/*,%s/<0;1>/*,%s/<0;1>/*))" % cosigners
            ),
        ]
        for d in nested:
            scope = _scope(d, 5, branch_index=1)
            scope.redeem_script = None
            self.assertTrue(d.owns(scope), msg=str(d))
            # a wrong redeem script can't make our scriptPubKey someone else's
            scope = _scope(d, 5, branch_index=1)
            scope.redeem_script = Script(b"\x00\x14" + bytes(20))
            self.assertTrue(d.owns(scope), msg=str(d))

        # Test negative owns of a "unknwon" type
        unknown = [
            Script(b"\x6a\x04" + b"test"),  # OP_RETURN
            Script(b"\x51\x02\x4e\x73"),  # P2A anchor
            Script(b""),  # Explicit fee output
        ]
        for d in descriptors:
            for spk in unknown:
                scope = _scope(d, 5, branch_index=1)
                scope.script_pubkey = spk
                self.assertFalse(d.owns(scope), msg="%s %s" % (d, spk))
            other = _scope(d, 6, branch_index=1)
            scope = _scope(d, 5, branch_index=1)
            scope.script_pubkey = other.script_pubkey
            self.assertFalse(d.owns(scope), msg=str(d))

    def test_constructor_flags(self):
        keys = tuple([ec.PrivateKey(bytes([i + 1] * 32)).to_public() for i in range(2)])
        ms = Descriptor.from_string("wsh(multi(1,%s,%s))" % keys).miniscript
        key = Descriptor.from_string("wpkh(%s)" % keys[0]).key
        tr_key = Descriptor.from_string("tr(%s)" % keys[0]).key
        cases = [
            # descriptor, scriptpubkey_type, is_wrapped, is_segwit
            (Descriptor(key=tr_key, taproot=True), "p2tr", False, True),
            (Descriptor(ms), "p2wsh", False, True),
            (Descriptor(ms, sh=True), "p2sh-p2wsh", True, True),
            (Descriptor(ms, sh=True, wsh=False), "p2sh", False, False),
            (Descriptor(key=key, wsh=False), "p2wpkh", False, True),
            (Descriptor(key=key, sh=True, wsh=False), "p2sh-p2wpkh", True, True),
            (Descriptor(key=key), "p2wpkh", False, True),
            (Descriptor(key=key, sh=True), "p2sh-p2wpkh", True, True),
            (Descriptor(key=key, wpkh=False), "p2pkh", False, False),
            (Descriptor(key=key, sh=True, wpkh=False), "p2sh", False, False),
        ]
        for d, spk_type, is_wrapped, is_segwit in cases:
            for dd in (d, Descriptor.from_string(str(d))):
                self.assertEqual(dd.script_pubkey(), d.script_pubkey(), msg=str(d))
                self.assertEqual((dd.wsh, dd.wpkh), (d.wsh, d.wpkh), msg=str(d))
                self.assertEqual(dd.scriptpubkey_type(), spk_type, msg=str(d))
                self.assertEqual(dd.is_wrapped, is_wrapped, msg=str(d))
                self.assertEqual(dd.is_segwit, is_segwit, msg=str(d))
                self.assertEqual(
                    dd.script_pubkey().script_type(),
                    "p2sh" if is_wrapped or spk_type == "p2sh" else spk_type,
                    msg=str(d),
                )
        self.assertIsNone(Descriptor(ms, wsh=False).scriptpubkey_type())

    def test_derive_preserves_key_order(self):
        keys = [
            "[73c5da0a/84h/1h/0h]xpub6Bm9M1SxZdzL3TxdNV8897FgtTLBgehR1wVNnMyJ5VLRK5n3tFqXxrCVnVQj4zooN4eFSkf6Sma84reWc5ZCXMxPbLXQs3BcaBdTd4YQa3B/<0;1>/*",
            "[b8688df1/84h/1h/0h]xpub6CnR9ceMJcBFAg8y4vVgVzyXt9AMriyKTKXnJr11BfFBqfRqXkBnBxsNhA8jA8aArgXohYigjE7Nb38iAbqgvqvR1uuAjFRKbrdqgnmR3gK/<0;1>/*",
            "[28645006/84h/1h/0h]xpub6CQsXJLdHPurvSJPjvbgsy1goTjuo5cQAQ6Yre5Sd2SxZ9wuSmhMttYQqqHQZAfA2j5HrSprnPWrgzgTkJyzzA4i7QhMfceNU8rASftZjjc/<0;1>/*",
            "[f57f296d/84h/1h/0h]xpub6DQWqHZqv3PvzWhbDRUEcEhasLZxGsiF4r7GTcmCZcdTXFB3JTYKKt3U9qDnPdV7XNRP7mGtJf6FF8hxGykp2FKczcvfUxHhw4uLLh7PsB4/<0;1>/*",
            "[dd1fad4d/84h/1h/0h]xpub6BnZob7d8SavYRAFaBXaNu5WftG6jKwSGiDWveKbbNkLisjhfcocV7H32MZKSk6YAsHii9743UzDKeuNfh8rqMTP9641LPKBSbotwfnEFgF/<0;1>/*",
        ]
        descriptors = [
            ("wpkh", "wpkh(%s)" % keys[0]),
            ("multi", "wsh(multi(2,%s,%s,%s,%s,%s))" % tuple(keys)),
            ("sortedmulti", "wsh(sortedmulti(3,%s,%s,%s,%s,%s))" % tuple(keys)),
            # A non-trivial miniscript policy embedding a multisig plus
            # additional pk() leaves, exercising recursive derivation order.
            (
                "miniscript",
                "wsh(andor(multi(2,%s,%s,%s),older(1008),pk(%s)))"
                % tuple(keys[:4]),
            ),
            # Taproot with an internal key and a taptree leaf.
            ("taproot", "tr(%s,pk(%s))" % (keys[0], keys[1])),
            (
                "taptree_multi_a",
                "tr(%s,{pk(%s),{pk(%s),multi_a(2,%s,%s)}})" % tuple(keys),
            ),
            (
                "taptree_sortedmulti_a",
                "tr(%s,{pk(%s),{pk(%s),sortedmulti_a(2,%s,%s)}})" % tuple(keys),
            ),
        ]
        for name, dstr in descriptors:
            desc = Descriptor.from_string(dstr)
            for branch_index in range(desc.num_branches):
                derived = desc.derive(7, branch_index=branch_index)
                self.assertEqual(
                    len(derived.keys),
                    len(desc.keys),
                    "key count changed for %s branch %d" % (name, branch_index),
                )
                for i, (orig, drv) in enumerate(zip(desc.keys, derived.keys)):
                    self.assertEqual(
                        orig.derive(7, branch_index=branch_index).key.to_base58(),
                        drv.key.to_base58(),
                        "key %d mismatch for %s branch %d" % (i, name, branch_index),
                    )

    def test_derive_preserves_key_order(self):
        keys = [
            "[73c5da0a/84h/1h/0h]xpub6Bm9M1SxZdzL3TxdNV8897FgtTLBgehR1wVNnMyJ5VLRK5n3tFqXxrCVnVQj4zooN4eFSkf6Sma84reWc5ZCXMxPbLXQs3BcaBdTd4YQa3B/<0;1>/*",
            "[b8688df1/84h/1h/0h]xpub6CnR9ceMJcBFAg8y4vVgVzyXt9AMriyKTKXnJr11BfFBqfRqXkBnBxsNhA8jA8aArgXohYigjE7Nb38iAbqgvqvR1uuAjFRKbrdqgnmR3gK/<0;1>/*",
            "[28645006/84h/1h/0h]xpub6CQsXJLdHPurvSJPjvbgsy1goTjuo5cQAQ6Yre5Sd2SxZ9wuSmhMttYQqqHQZAfA2j5HrSprnPWrgzgTkJyzzA4i7QhMfceNU8rASftZjjc/<0;1>/*",
            "[f57f296d/84h/1h/0h]xpub6DQWqHZqv3PvzWhbDRUEcEhasLZxGsiF4r7GTcmCZcdTXFB3JTYKKt3U9qDnPdV7XNRP7mGtJf6FF8hxGykp2FKczcvfUxHhw4uLLh7PsB4/<0;1>/*",
            "[dd1fad4d/84h/1h/0h]xpub6BnZob7d8SavYRAFaBXaNu5WftG6jKwSGiDWveKbbNkLisjhfcocV7H32MZKSk6YAsHii9743UzDKeuNfh8rqMTP9641LPKBSbotwfnEFgF/<0;1>/*",
        ]
        descriptors = [
            ("wpkh", "wpkh(%s)" % keys[0]),
            ("multi", "wsh(multi(2,%s,%s,%s,%s,%s))" % tuple(keys)),
            ("sortedmulti", "wsh(sortedmulti(3,%s,%s,%s,%s,%s))" % tuple(keys)),
            # A non-trivial miniscript policy embedding a multisig plus
            # additional pk() leaves, exercising recursive derivation order.
            (
                "miniscript",
                "wsh(andor(multi(2,%s,%s,%s),older(1008),pk(%s)))"
                % tuple(keys[:4]),
            ),
            # Taproot with an internal key and a taptree leaf.
            ("taproot", "tr(%s,pk(%s))" % (keys[0], keys[1])),
            (
                "taptree_multi_a",
                "tr(%s,{pk(%s),{pk(%s),multi_a(2,%s,%s)}})" % tuple(keys),
            ),
            (
                "taptree_sortedmulti_a",
                "tr(%s,{pk(%s),{pk(%s),sortedmulti_a(2,%s,%s)}})" % tuple(keys),
            ),
        ]
        for name, dstr in descriptors:
            desc = Descriptor.from_string(dstr)
            for branch_index in range(desc.num_branches):
                derived = desc.derive(7, branch_index=branch_index)
                self.assertEqual(
                    len(derived.keys),
                    len(desc.keys),
                    "key count changed for %s branch %d" % (name, branch_index),
                )
                for i, (orig, drv) in enumerate(zip(desc.keys, derived.keys)):
                    self.assertEqual(
                        orig.derive(7, branch_index=branch_index).key.to_base58(),
                        drv.key.to_base58(),
                        "key %d mismatch for %s branch %d" % (i, name, branch_index),
                    )


# test that:
# + str(d) == d
# + compile() works correctly
# - derived key works with:
#   - [mfp/der]xpub
#   - wif
#   - xprv
#   - xpub/fixed
#   - xpub/<allowed_set>/*
#   - xpub/123/0/*/4
#   - xpub/{receive:0,change:1,revault:2,whatever:4}/*
#   - xpub/0/* should make it recv-only

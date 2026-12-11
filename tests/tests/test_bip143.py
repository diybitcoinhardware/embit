"""Published BIP143 vectors for transaction and PSBT signing hashes."""

from binascii import unhexlify
from io import BytesIO
from unittest import TestCase

from embit import script
from embit.psbt import PSBT
from embit.psbtview import PSBTView
from embit.transaction import Transaction, TransactionOutput

# BIP143's P2SH-P2WSH 6-of-6 example, including all six signature hash types:
# https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki#p2sh-p2wsh
UNSIGNED_TX = (
    "010000000136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b9"
    "6e0100000000ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc0631e88a"
    "821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af511e6e84c138db"
    "bd3c3ee41588ac00000000"
)
WITNESS_SCRIPT = (
    "56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba321"
    "03b28f0c28bfab54554ae8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b21034b"
    "8113d703413d57761b8b9781957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6"
    "afecb833092a9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6d48b1131"
    "e94ba04d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b3302e"
    "e2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b56ae"
)
AMOUNT = 987654321
EXPECTED = (
    # ALL, NONE, SINGLE, followed by each with ANYONECANPAY.
    (1, "185c0be5263dce5b4bb50a047973c1b6272bfbd0103a89444597dc40b248ee7c"),
    (2, "e9733bc60ea13c95c6527066bb975a2ff29a925e80aa14c213f686cbae5d2f36"),
    (3, "1e1f1c303dc025bd664acb72e583e933fae4cff9148bf78c157d1e8f78530aea"),
    (129, "2a67f03e63a6a422125878b40b82da593be8d4efaafe88ee528af6e5a9955c6e"),
    (130, "781ba15f3779d5542ce8ecb5c18716733a5ee42a6f51488ec96154934e2c890a"),
    (131, "511e8e52ed574121fc1b654970395502128263f62662e076dc6baf05c2e6a99b"),
)


class Bip143Test(TestCase):
    def make_psbt(self, version=None):
        psbt = PSBT(Transaction.from_string(UNSIGNED_TX), version=version)
        witness_script = script.Script(unhexlify(WITNESS_SCRIPT))
        redeem_script = script.p2wsh(witness_script)
        psbt.inputs[0].witness_utxo = TransactionOutput(
            AMOUNT, script.p2sh(redeem_script)
        )
        psbt.inputs[0].redeem_script = redeem_script
        psbt.inputs[0].witness_script = witness_script
        return psbt

    def test_published_sighashes(self):
        """Compare every API to fixed BIP digests, not just to each other."""
        for version in (None, 2):
            psbt = self.make_psbt(version)
            view = PSBTView.view(BytesIO(psbt.serialize()))
            # Reuse each object across hash modes to also exercise cached hashes.
            for hash_type, expected in EXPECTED:
                expected = unhexlify(expected)
                witness_script = psbt.inputs[0].witness_script
                self.assertEqual(
                    psbt.tx.sighash_segwit(0, witness_script, AMOUNT, hash_type),
                    expected,
                    "Transaction: hash type %d" % hash_type,
                )
                self.assertEqual(
                    psbt.sighash(0, hash_type),
                    expected,
                    "PSBT version %s: hash type %d" % (version, hash_type),
                )
                self.assertEqual(
                    view.sighash(0, hash_type),
                    expected,
                    "PSBTView version %s: hash type %d" % (version, hash_type),
                )

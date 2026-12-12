from ..misc import read_until
from .errors import DescriptorError, MiniscriptError
from .base import DescriptorBase
from .arguments import Key, KeyHash, Number, Raw32, Raw20

# BIP 379 limits, Core's values
MAX_OPS_PER_SCRIPT = 201
MAX_STANDARD_P2WSH_STACK_ITEMS = 100
MAX_STANDARD_P2WSH_SCRIPT_SIZE = 3600
MAX_SCRIPT_ELEMENT_SIZE = 520
MAX_STACK_SIZE = 1000
# Core's MaxScriptSize() for tapscript
MAX_TAPSCRIPT_SIZE = 329482
SEQUENCE_LOCKTIME_TYPE_FLAG = 1 << 22
LOCKTIME_THRESHOLD = 500000000

# Core's CalcOps() and CalcStackSize(), None: no (dis)satisfaction


def _add(*nums):
    if None in nums:
        return None
    return sum(nums)


def _max(a, b):
    if a is None:
        return b
    if b is None:
        return a
    return max(a, b)


# stack size: (netdiff, exec), Core's SatInfo


def _cat(*parts):
    res = (0, 0)
    for b in parts:
        if res is None or b is None:
            return None
        res = (res[0] + b[0], max(b[1], b[0] + res[1]))
    return res


def _union(a, b):
    if a is None:
        return b
    if b is None:
        return a
    return (max(a[0], b[0]), max(a[1], b[1]))


PUSH = DUP = SIZE = (-1, 0)
NOP = HASH = ZERO_NOT_EQUAL = (0, 0)
IF = BINOP = EQUAL = CHECKSIG = VERIFY = (1, 1)
EQUALVERIFY = (2, 2)


def _in_all(chars, *props):
    for p in props:
        chars = "".join([c for c in chars if c in p])
    return chars


def _in_any(chars, *props):
    found = "".join(props)
    return "".join([c for c in chars if c in found])


def _inputs(*props):
    # z or o of parts run one after another
    n = sum([0 if "z" in p else 1 if "o" in p else 2 for p in props])
    return "z" if n == 0 else "o" if n == 1 else ""


def _locks(*props):
    return _in_any("ghij", *props) + _in_all("k", *props)


def _locks_and(px, py):
    # k is lost if height and time locks of a kind meet
    for a, b in ("gh", "hg", "ij", "ji"):
        if a in px and b in py:
            return _in_any("ghij", px, py)
    return _locks(px, py)


def _key_id(key):
    # as Core: compare at index 0 of the first branch
    if key.can_derive:
        key = key.derive(0)
    pub = key.get_public_key()
    # pkh() also takes a bare hash
    return pub if isinstance(pub, str) else pub.sec()


class Miniscript(DescriptorBase):
    def __init__(self, *args, **kwargs):
        self.args = args
        self.taproot = kwargs.get("taproot", False)
        self._cache = {}

    def compile(self):
        return self.inner_compile()

    def verify(self):
        for arg in self.args:
            if isinstance(arg, Miniscript):
                if arg.taproot != self.taproot:
                    raise MiniscriptError("Can't mix tapscript and P2WSH miniscript")
                arg.verify()

    def verify_sane(self, p2sh=False):
        """Core's IsSane() checks (BIP 379), except duplicate keys"""
        # children first, MicroPython has a small stack
        nodes = [self]
        for node in nodes:
            nodes.extend([a for a in node.args if isinstance(a, Miniscript)])
        nodes.reverse()
        for node in nodes:
            node.type, node.properties
        self.verify()
        # stack and ops need a valid tree
        for node in nodes:
            node.stack
            if not self.taproot:
                node.ops
        if self.type != "B":
            raise DescriptorError("Top level miniscript should be 'B'")
        if self.taproot:
            max_size = MAX_TAPSCRIPT_SIZE
        elif p2sh:
            # redeem script is pushed as one element
            max_size = MAX_SCRIPT_ELEMENT_SIZE
        else:
            max_size = MAX_STANDARD_P2WSH_SCRIPT_SIZE
        if len(self.compile()) > max_size:
            raise MiniscriptError("Script is larger than %d bytes" % max_size)
        props = self.properties
        if "m" not in props:
            raise MiniscriptError("Miniscript is malleable")
        if "s" not in props:
            raise MiniscriptError("Miniscript is satisfiable without a signature")
        if "k" not in props:
            raise MiniscriptError("Miniscript mixes height and time locks")
        stack = self.stack[0]
        if stack is None:
            raise MiniscriptError("Miniscript is not satisfiable")
        # +1: the B result
        if self.taproot:
            if stack[1] + 1 > MAX_STACK_SIZE:
                raise MiniscriptError(
                    "Satisfaction exceeds %d stack items" % MAX_STACK_SIZE
                )
        else:
            count, ops_sat, _ = self.ops
            if count + ops_sat > MAX_OPS_PER_SCRIPT:
                raise MiniscriptError(
                    "Satisfaction exceeds %d ops" % MAX_OPS_PER_SCRIPT
                )
            if stack[0] + 1 > MAX_STANDARD_P2WSH_STACK_ITEMS:
                raise MiniscriptError(
                    "Satisfaction exceeds %d witness items"
                    % MAX_STANDARD_P2WSH_STACK_ITEMS
                )

    def verify_distinct_keys(self):
        """Parse time only, as in Core"""
        # Core skips a whole-script multi()
        if not isinstance(self, Multi):
            ids = [_key_id(k) for k in self.keys]
            if len(set(ids)) != len(ids):
                raise MiniscriptError("Miniscript has duplicate keys")

    @property
    def keys(self):
        return sum(
            [arg.keys for arg in self.args if isinstance(arg, Miniscript)],
            [k for k in self.args if isinstance(k, Key) or isinstance(k, KeyHash)],
        )

    def _map_args(self, method, *params):
        args = [
            getattr(arg, method)(*params) if hasattr(arg, method) else arg
            for arg in self.args
        ]
        res = type(self)(*args, taproot=self.taproot)
        # cached values don't depend on keys
        res._cache = self._cache
        return res

    def derive(self, idx, branch_index=None):
        return self._map_args("derive", idx, branch_index)

    def to_public(self):
        return self._map_args("to_public")

    def branch(self, branch_index):
        return self._map_args("branch", branch_index)

    def _cached(self, name):
        # once per node, so checks stay linear
        if name not in self._cache:
            self._cache[name] = getattr(self.equivalent(), "calc_" + name)()
        return self._cache[name]

    @property
    def type(self):
        return self._cached("type")

    @property
    def properties(self):
        """Core's type properties"""
        return self._cached("properties")

    @property
    def ops(self):
        """(ops, multisig keys to sat, to dsat)"""
        return self._cached("ops")

    @property
    def stack(self):
        """(sat, dsat) stack sizes"""
        return self._cached("stack")

    def equivalent(self):
        """What this is shorthand for, or itself"""
        return self

    def calc_type(self):
        return self.TYPE

    def calc_properties(self):
        return self.PROPS

    def calc_ops(self):
        return self.OPS

    def calc_stack(self):
        return self.STACK

    @classmethod
    def read_from(cls, s, taproot=False):
        def wrapped(m_script):
            for w in reversed(wrappers):
                if w not in WRAPPER_NAMES:
                    raise MiniscriptError("Unknown wrapper")
                WrapperCls = WRAPPERS[WRAPPER_NAMES.index(w)]
                m_script = WrapperCls(m_script, taproot=taproot)
            return m_script

        op, char = read_until(s, b"(,)")
        if char in (b",", b")"):
            s.seek(-1, 1)
        op = op.decode()
        wrappers = ""
        if ":" in op:
            wrappers, op = op.split(":")
        # handle boolean literals: 0 or 1
        if op in ("0", "1"):
            literal = JustOne if op == "1" else JustZero
            miniscript = literal(taproot=taproot)
            return wrapped(miniscript)
        if char != b"(":
            raise MiniscriptError("Missing operator")
        if op not in OPERATOR_NAMES:
            raise MiniscriptError("Unknown operator '%s'" % op)
        # number of arguments, classes of args, compile fn, type, validity checker
        MiniscriptCls = OPERATORS[OPERATOR_NAMES.index(op)]
        args = MiniscriptCls.read_arguments(s, taproot=taproot)
        miniscript = MiniscriptCls(*args, taproot=taproot)
        return wrapped(miniscript)

    @classmethod
    def read_arguments(cls, s, taproot=False):
        args = []
        if cls.NARGS is None:
            if type(cls.ARGCLS) == tuple:
                firstcls, nextcls = cls.ARGCLS
            else:
                firstcls, nextcls = cls.ARGCLS, cls.ARGCLS
            args.append(firstcls.read_from(s, taproot=taproot))
            while True:
                char = s.read(1)
                if char == b",":
                    args.append(nextcls.read_from(s, taproot=taproot))
                elif char == b")":
                    break
                else:
                    raise MiniscriptError(
                        "Expected , or ), got: %s" % (char + s.read())
                    )
        else:
            for i in range(cls.NARGS):
                args.append(cls.ARGCLS.read_from(s, taproot=taproot))
                if i < cls.NARGS - 1:
                    char = s.read(1)
                    if char != b",":
                        raise MiniscriptError("Missing arguments, %s" % char)
            char = s.read(1)
            if char != b")":
                raise MiniscriptError("Expected ) got %s" % (char + s.read()))
        return args

    def __str__(self):
        return type(self).NAME + "(" + ",".join([str(arg) for arg in self.args]) + ")"

    def __len__(self):
        """Length of the compiled script, override this if you know the length"""
        return len(self.compile())

    def len_args(self):
        return sum([len(arg) for arg in self.args])


########### Known fragments (miniscript operators) ##############


class JustZero(Miniscript):
    TYPE = "B"
    PROPS = "zudesmxk"
    OPS = (0, None, 0)
    STACK = (None, PUSH)

    def inner_compile(self):
        return Number(0).compile()

    def __str__(self):
        return "0"


class JustOne(Miniscript):
    TYPE = "B"
    PROPS = "zufmxk"
    OPS = (0, 0, None)
    STACK = (PUSH, None)

    def inner_compile(self):
        return Number(1).compile()

    def __str__(self):
        return "1"


class OneArg(Miniscript):
    NARGS = 1

    # small handy functions
    @property
    def arg(self):
        return self.args[0]

    @property
    def carg(self):
        return self.arg.compile()


class PkK(OneArg):
    # <key>
    NAME = "pk_k"
    ARGCLS = Key
    TYPE = "K"
    PROPS = "onudesmxk"
    OPS = (0, 0, 0)
    STACK = (PUSH, PUSH)

    def inner_compile(self):
        return self.carg

    def __len__(self):
        return self.len_args()


class PkH(OneArg):
    # DUP HASH160 <HASH160(key)> EQUALVERIFY
    NAME = "pk_h"
    ARGCLS = KeyHash
    TYPE = "K"
    PROPS = "nudesmxk"
    OPS = (3, 0, 0)
    STACK = (_cat(DUP, HASH, PUSH, EQUALVERIFY),) * 2

    def inner_compile(self):
        return b"\x76\xa9" + self.carg + b"\x88"

    def __len__(self):
        return self.len_args() + 3


class Older(OneArg):
    # <n> CHECKSEQUENCEVERIFY
    NAME = "older"
    ARGCLS = Number
    TYPE = "B"
    OPS = (1, 0, None)
    STACK = (_cat(PUSH, NOP), None)

    def inner_compile(self):
        return self.carg + b"\xb2"

    def verify(self):
        super().verify()
        if (self.arg.num < 1) or (self.arg.num >= 0x80000000):
            raise MiniscriptError(
                "%s should have an argument in range [1, 0x80000000)" % self.NAME
            )

    def calc_properties(self):
        # relative lock, g: time, h: height
        return "zfmxk" + ("g" if self.arg.num & SEQUENCE_LOCKTIME_TYPE_FLAG else "h")

    def __len__(self):
        return self.len_args() + 1


class After(Older):
    # <n> CHECKLOCKTIMEVERIFY
    NAME = "after"

    def inner_compile(self):
        return self.carg + b"\xb1"

    def calc_properties(self):
        # absolute lock, i: time, j: height
        return "zfmxk" + ("i" if self.arg.num >= LOCKTIME_THRESHOLD else "j")


class Sha256(OneArg):
    # SIZE <32> EQUALVERIFY SHA256 <h> EQUAL
    NAME = "sha256"
    ARGCLS = Raw32
    TYPE = "B"
    PROPS = "onudmk"
    OPS = (4, 0, None)
    STACK = (_cat(SIZE, PUSH, EQUALVERIFY, HASH, PUSH, EQUAL), None)

    def inner_compile(self):
        return b"\x82" + Number(32).compile() + b"\x88\xa8" + self.carg + b"\x87"

    def __len__(self):
        return self.len_args() + 6


class Hash256(Sha256):
    # SIZE <32> EQUALVERIFY HASH256 <h> EQUAL
    NAME = "hash256"

    def inner_compile(self):
        return b"\x82" + Number(32).compile() + b"\x88\xaa" + self.carg + b"\x87"


class Ripemd160(Sha256):
    # SIZE <32> EQUALVERIFY RIPEMD160 <h> EQUAL
    NAME = "ripemd160"
    ARGCLS = Raw20

    def inner_compile(self):
        return b"\x82" + Number(32).compile() + b"\x88\xa6" + self.carg + b"\x87"


class Hash160(Ripemd160):
    # SIZE <32> EQUALVERIFY HASH160 <h> EQUAL
    NAME = "hash160"

    def inner_compile(self):
        return b"\x82" + Number(32).compile() + b"\x88\xa9" + self.carg + b"\x87"


class AndOr(Miniscript):
    # [X] NOTIF [Z] ELSE [Y] ENDIF
    NAME = "andor"
    NARGS = 3
    ARGCLS = Miniscript

    def calc_type(self):
        # same as Y/Z
        return self.args[1].type

    def verify(self):
        # requires: X is Bdu; Y and Z are both B, K, or V
        super().verify()
        if self.args[0].type != "B":
            raise MiniscriptError("andor: X should be 'B'")
        px = self.args[0].properties
        if "d" not in px or "u" not in px:
            raise MiniscriptError("andor: X should be 'du'")
        if self.args[1].type != self.args[2].type:
            raise MiniscriptError("andor: Y and Z should have the same types")
        if self.args[1].type not in "BKV":
            raise MiniscriptError("andor: Y and Z should be B K or V")

    def calc_properties(self):
        px, py, pz = [arg.properties for arg in self.args]
        props = "x" + _locks(_locks_and(px, py), pz)
        props += _in_all("z", px, py, pz) + _in_all("u", py, pz) + _in_all("d", pz)
        if ("z" in px and "o" in py and "o" in pz) or (
            "o" in px and "z" in py and "z" in pz
        ):
            props += "o"
        if "s" in px or "s" in py:
            props += _in_all("s", pz)
        if "s" in px or "f" in py:
            props += _in_all("fe", pz)
        if "e" in px and _in_any("s", px, py, pz):
            props += _in_all("m", px, py, pz)
        return props

    def calc_ops(self):
        x, y, z = [arg.ops for arg in self.args]
        return (
            3 + x[0] + y[0] + z[0],
            _max(_add(y[1], x[1]), _add(x[2], z[1])),
            _add(x[2], z[2]),
        )

    def calc_stack(self):
        x, y, z = [arg.stack for arg in self.args]
        return (
            _union(_cat(x[0], IF, y[0]), _cat(x[1], IF, z[0])),
            _cat(x[1], IF, z[1]),
        )

    def inner_compile(self):
        return (
            self.args[0].compile()
            + b"\x64"
            + self.args[2].compile()
            + b"\x67"
            + self.args[1].compile()
            + b"\x68"
        )

    def __len__(self):
        return self.len_args() + 3


class AndV(Miniscript):
    # [X] [Y]
    NAME = "and_v"
    NARGS = 2
    ARGCLS = Miniscript

    def inner_compile(self):
        return self.args[0].compile() + self.args[1].compile()

    def __len__(self):
        return self.len_args()

    def verify(self):
        # X is V; Y is B, K, or V
        super().verify()
        if self.args[0].type != "V":
            raise MiniscriptError("and_v: X should be 'V'")
        if self.args[1].type not in "BKV":
            raise MiniscriptError("and_v: Y should be B K or V")

    def calc_type(self):
        # same as Y
        return self.args[1].type

    def calc_properties(self):
        px, py = [arg.properties for arg in self.args]
        props = _inputs(px, py) + _locks_and(px, py)
        props += _in_all("m", px, py) + _in_any("s", px, py) + _in_all("ux", py)
        if "n" in px or ("z" in px and "n" in py):
            props += "n"
        if "f" in py or "s" in px:
            props += "f"
        return props

    def calc_ops(self):
        x, y = [arg.ops for arg in self.args]
        return (x[0] + y[0], _add(x[1], y[1]), None)

    def calc_stack(self):
        x, y = [arg.stack for arg in self.args]
        return (_cat(x[0], y[0]), None)


class AndB(Miniscript):
    # [X] [Y] BOOLAND
    NAME = "and_b"
    NARGS = 2
    ARGCLS = Miniscript
    TYPE = "B"

    def inner_compile(self):
        return self.args[0].compile() + self.args[1].compile() + b"\x9a"

    def __len__(self):
        return self.len_args() + 1

    def verify(self):
        # X is B; Y is W
        super().verify()
        if self.args[0].type != "B":
            raise MiniscriptError("and_b: X should be B")
        if self.args[1].type != "W":
            raise MiniscriptError("and_b: Y should be W")

    def calc_properties(self):
        px, py = [arg.properties for arg in self.args]
        props = "ux" + _inputs(px, py) + _locks_and(px, py)
        props += _in_all("dm", px, py) + _in_any("s", px, py)
        if "n" in px or ("z" in px and "n" in py):
            props += "n"
        if "s" in px and "s" in py:
            props += _in_all("e", px, py)
        if (
            ("f" in px and "f" in py)
            or ("s" in px and "f" in px)
            or ("s" in py and "f" in py)
        ):
            props += "f"
        return props

    def calc_ops(self):
        x, y = [arg.ops for arg in self.args]
        return (1 + x[0] + y[0], _add(x[1], y[1]), _add(x[2], y[2]))

    def calc_stack(self):
        x, y = [arg.stack for arg in self.args]
        return (_cat(x[0], y[0], BINOP), _cat(x[1], y[1], BINOP))


class AndN(Miniscript):
    # [X] NOTIF 0 ELSE [Y] ENDIF
    # andor(X,Y,0)
    NAME = "and_n"
    NARGS = 2
    ARGCLS = Miniscript

    def inner_compile(self):
        return (
            self.args[0].compile()
            + b"\x64"
            + Number(0).compile()
            + b"\x67"
            + self.args[1].compile()
            + b"\x68"
        )

    def __len__(self):
        return self.len_args() + 4

    def verify(self):
        # requires: X is Bdu; Y and Z are both B, K, or V
        super().verify()
        if self.args[0].type != "B":
            raise MiniscriptError("and_n: X should be 'B'")
        px = self.args[0].properties
        if "d" not in px or "u" not in px:
            raise MiniscriptError("and_n: X should be 'du'")
        if self.args[1].type != "B":
            raise MiniscriptError("and_n: Y should be B")

    def equivalent(self):
        zero = JustZero(taproot=self.taproot)
        return AndOr(self.args[0], self.args[1], zero, taproot=self.taproot)


class OrB(Miniscript):
    # [X] [Z] BOOLOR
    NAME = "or_b"
    NARGS = 2
    ARGCLS = Miniscript
    TYPE = "B"

    def inner_compile(self):
        return self.args[0].compile() + self.args[1].compile() + b"\x9b"

    def __len__(self):
        return self.len_args() + 1

    def verify(self):
        # X is Bd; Z is Wd
        super().verify()
        if self.args[0].type != "B":
            raise MiniscriptError("or_b: X should be B")
        if "d" not in self.args[0].properties:
            raise MiniscriptError("or_b: X should be d")
        if self.args[1].type != "W":
            raise MiniscriptError("or_b: Z should be W")
        if "d" not in self.args[1].properties:
            raise MiniscriptError("or_b: Z should be d")

    def calc_properties(self):
        px, pz = [arg.properties for arg in self.args]
        props = "dux" + _inputs(px, pz) + _locks(px, pz) + _in_all("se", px, pz)
        if "e" in px and "e" in pz and _in_any("s", px, pz):
            props += _in_all("m", px, pz)
        return props

    def calc_ops(self):
        x, z = [arg.ops for arg in self.args]
        return (
            1 + x[0] + z[0],
            _max(_add(x[1], z[2]), _add(z[1], x[2])),
            _add(x[2], z[2]),
        )

    def calc_stack(self):
        x, z = [arg.stack for arg in self.args]
        return (
            _cat(_union(_cat(x[0], z[1]), _cat(x[1], z[0])), BINOP),
            _cat(x[1], z[1], BINOP),
        )


class OrC(Miniscript):
    # [X] NOTIF [Z] ENDIF
    NAME = "or_c"
    NARGS = 2
    ARGCLS = Miniscript
    TYPE = "V"

    def inner_compile(self):
        return self.args[0].compile() + b"\x64" + self.args[1].compile() + b"\x68"

    def __len__(self):
        return self.len_args() + 2

    def verify(self):
        # X is Bdu; Z is V
        super().verify()
        if self.args[0].type != "B":
            raise MiniscriptError("or_c: X should be B")
        if self.args[1].type != "V":
            raise MiniscriptError("or_c: Z should be V")
        px = self.args[0].properties
        if "d" not in px or "u" not in px:
            raise MiniscriptError("or_c: X should be du")

    def calc_properties(self):
        px, pz = [arg.properties for arg in self.args]
        props = "fx" + _locks(px, pz) + _in_all("zs", px, pz)
        if "o" in px and "z" in pz:
            props += "o"
        if "e" in px and _in_any("s", px, pz):
            props += _in_all("m", px, pz)
        return props

    def calc_ops(self):
        x, z = [arg.ops for arg in self.args]
        return (2 + x[0] + z[0], _max(x[1], _add(z[1], x[2])), None)

    def calc_stack(self):
        x, z = [arg.stack for arg in self.args]
        return (_union(_cat(x[0], IF), _cat(x[1], IF, z[0])), None)


class OrD(Miniscript):
    # [X] IFDUP NOTIF [Z] ENDIF
    NAME = "or_d"
    NARGS = 2
    ARGCLS = Miniscript
    TYPE = "B"

    def inner_compile(self):
        return self.args[0].compile() + b"\x73\x64" + self.args[1].compile() + b"\x68"

    def __len__(self):
        return self.len_args() + 3

    def verify(self):
        # X is Bdu; Z is B
        super().verify()
        if self.args[0].type != "B":
            raise MiniscriptError("or_d: X should be B")
        if self.args[1].type != "B":
            raise MiniscriptError("or_d: Z should be B")
        px = self.args[0].properties
        if "d" not in px or "u" not in px:
            raise MiniscriptError("or_d: X should be du")

    def calc_properties(self):
        px, pz = [arg.properties for arg in self.args]
        props = "x" + _locks(px, pz) + _in_all("zs", px, pz) + _in_all("ufde", pz)
        if "o" in px and "z" in pz:
            props += "o"
        if "e" in px and _in_any("s", px, pz):
            props += _in_all("m", px, pz)
        return props

    def calc_ops(self):
        x, z = [arg.ops for arg in self.args]
        return (3 + x[0] + z[0], _max(x[1], _add(z[1], x[2])), _add(x[2], z[2]))

    def calc_stack(self):
        x, z = [arg.stack for arg in self.args]
        # IFDUP only copies a nonzero result
        return (
            _union(_cat(x[0], (-1, 0), IF), _cat(x[1], (0, 0), IF, z[0])),
            _cat(x[1], (0, 0), IF, z[1]),
        )


class OrI(Miniscript):
    # IF [X] ELSE [Z] ENDIF
    NAME = "or_i"
    NARGS = 2
    ARGCLS = Miniscript

    def inner_compile(self):
        return (
            b"\x63"
            + self.args[0].compile()
            + b"\x67"
            + self.args[1].compile()
            + b"\x68"
        )

    def __len__(self):
        return self.len_args() + 3

    def verify(self):
        # both are B, K, or V
        super().verify()
        if self.args[0].type != self.args[1].type:
            raise MiniscriptError("or_i: X and Z should be the same type")
        if self.args[0].type not in "BKV":
            raise MiniscriptError("or_i: X and Z should be B K or V")

    def calc_type(self):
        return self.args[0].type

    def calc_properties(self):
        px, pz = [arg.properties for arg in self.args]
        props = "x" + _locks(px, pz) + _in_all("ufs", px, pz) + _in_any("d", px, pz)
        if "z" in px and "z" in pz:
            props += "o"
        if _in_any("f", px, pz):
            props += _in_any("e", px, pz)
        if _in_any("s", px, pz):
            props += _in_all("m", px, pz)
        return props

    def calc_ops(self):
        x, z = [arg.ops for arg in self.args]
        return (3 + x[0] + z[0], _max(x[1], z[1]), _max(x[2], z[2]))

    def calc_stack(self):
        x, z = [arg.stack for arg in self.args]
        return (_cat(IF, _union(x[0], z[0])), _cat(IF, _union(x[1], z[1])))


class Thresh(Miniscript):
    # [X1] [X2] ADD ... [Xn] ADD ... <k> EQUAL
    NAME = "thresh"
    NARGS = None
    ARGCLS = (Number, Miniscript)
    TYPE = "B"

    def inner_compile(self):
        return (
            self.args[1].compile()
            + b"".join([arg.compile() + b"\x93" for arg in self.args[2:]])
            + self.args[0].compile()
            + b"\x87"
        )

    def __len__(self):
        return self.len_args() + len(self.args) - 1

    def verify(self):
        # 1 <= k <= n; X1 is Bdu; others are Wdu
        super().verify()
        if self.args[0].num < 1 or self.args[0].num >= len(self.args):
            raise MiniscriptError(
                "thresh: Invalid k! Should be 1 <= k <= %d, got %d"
                % (len(self.args) - 1, self.args[0].num)
            )
        if self.args[1].type != "B":
            raise MiniscriptError("thresh: X1 should be B")
        px = self.args[1].properties
        if "d" not in px or "u" not in px:
            raise MiniscriptError("thresh: X1 should be du")
        for i, arg in enumerate(self.args[2:]):
            if arg.type != "W":
                raise MiniscriptError("thresh: X%d should be W" % (i + 1))
            p = arg.properties
            if "d" not in p or "u" not in p:
                raise MiniscriptError("thresh: X%d should be du" % (i + 1))

    def calc_properties(self):
        k = self.args[0].num
        parr = [arg.properties for arg in self.args[1:]]
        unsigned = len([p for p in parr if "s" not in p])
        props = "du" + _inputs(*parr)
        em = _in_all("em", *parr)
        if unsigned == 0 and "e" in em:
            props += "e"
        if unsigned <= k and em == "em":
            props += "m"
        if unsigned < k:
            props += "s"
        if k > 1:
            locks = "k"
            for p in parr:
                locks = _locks_and(locks, p)
        else:
            locks = _locks(*parr)
        return props + locks

    def _best(self, costs, last, cat, union):
        # best[j]: largest cost with j children satisfied, or None.
        # last follows every child but the first
        k = self.args[0].num
        best = [cat()] + [None] * k
        for i, (sat, dsat) in enumerate(costs):
            for j in range(min(i + 1, k), -1, -1):
                cost = cat(best[j], dsat)
                if j > 0:
                    cost = union(cost, cat(best[j - 1], sat))
                best[j] = cat(cost, last) if i else cost
        return best[k], best[0]

    def calc_ops(self):
        ops = [arg.ops for arg in self.args[1:]]
        sat, dsat = self._best([x[1:] for x in ops], 0, _add, _max)
        return (sum([x[0] + 1 for x in ops]), sat, dsat)

    def calc_stack(self):
        stacks = [arg.stack for arg in self.args[1:]]
        sat, dsat = self._best(stacks, BINOP, _cat, _union)
        return (_cat(sat, PUSH, EQUAL), _cat(dsat, PUSH, EQUAL))


class Multi(Miniscript):
    # <k> <key1> ... <keyn> <n> CHECKMULTISIG
    NAME = "multi"
    NARGS = None
    ARGCLS = (Number, Key)
    TYPE = "B"
    PROPS = "nudesmk"
    _expected_taproot = False

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.taproot is not self._expected_taproot:
            raise MiniscriptError(
                "%s can't be used if taproot is %s" % (self.NAME, self.taproot)
            )

    def inner_compile(self):
        return (
            b"".join([arg.compile() for arg in self.args])
            + Number(len(self.args) - 1).compile()
            + b"\xae"
        )

    def __len__(self):
        return self.len_args() + 2

    def verify(self):
        super().verify()
        if self.args[0].num < 1 or self.args[0].num > (len(self.args) - 1):
            raise MiniscriptError(
                "multi: 1 <= k <= %d, got %d" % ((len(self.args) - 1), self.args[0].num)
            )

    def calc_ops(self):
        # CHECKMULTISIG counts its keys as ops
        n = len(self.args) - 1
        return (1, n, n)

    def calc_stack(self):
        # k+1 elements in, up to n+k+3
        k, n = self.args[0].num, len(self.args) - 1
        return ((k, k + n + 2),) * 2


class Sortedmulti(Multi):
    # <k> <key1> ... <keyn> <n> CHECKMULTISIG
    NAME = "sortedmulti"

    def inner_compile(self):
        return (
            self.args[0].compile()
            + b"".join(sorted([arg.compile() for arg in self.args[1:]]))
            + Number(len(self.args) - 1).compile()
            + b"\xae"
        )


class MultiA(Multi):
    # <key1> CHECKSIG <key2> CHECKSIGADD ... <keyN> CHECKSIGNADD <k> NUMEQUAL
    NAME = "multi_a"
    PROPS = "udesmk"
    _expected_taproot = True

    def inner_compile(self):
        return (
            self.args[1].compile()
            + b"\xac"
            + b"".join([arg.compile() + b"\xba" for arg in self.args[2:]])
            + self.args[0].compile()
            + b"\x9c"
        )

    def __len__(self):
        return self.len_args() + len(self.args)

    def calc_ops(self):
        return (len(self.args), 0, 0)

    def calc_stack(self):
        # n sigs in, up to n+1
        n = len(self.args) - 1
        return ((n - 1, n),) * 2


class SortedmultiA(MultiA):
    # <key1> CHECKSIG <key2> CHECKSIGADD ... <keyN> CHECKSIGNADD <k> NUMEQUAL
    NAME = "sortedmulti_a"

    def inner_compile(self):
        keys = list(sorted([k.compile() for k in self.args[1:]]))
        return (
            keys[0]
            + b"\xac"
            + b"".join([k + b"\xba" for k in keys[1:]])
            + self.args[0].compile()
            + b"\x9c"
        )


class Pk(OneArg):
    # <key> CHECKSIG
    NAME = "pk"
    ARGCLS = Key
    TYPE = "B"

    def inner_compile(self):
        return self.carg + b"\xac"

    def __len__(self):
        return self.len_args() + 1

    def equivalent(self):
        return C(PkK(self.arg, taproot=self.taproot), taproot=self.taproot)


class Pkh(OneArg):
    # DUP HASH160 <HASH160(key)> EQUALVERIFY CHECKSIG
    NAME = "pkh"
    ARGCLS = KeyHash
    TYPE = "B"

    def inner_compile(self):
        return b"\x76\xa9" + self.carg + b"\x88\xac"

    def __len__(self):
        return self.len_args() + 4

    def equivalent(self):
        return C(PkH(self.arg, taproot=self.taproot), taproot=self.taproot)

    # TODO: 0, 1 - they are without brackets, so it should be different...


OPERATORS = [
    PkK,
    PkH,
    Older,
    After,
    Sha256,
    Hash256,
    Ripemd160,
    Hash160,
    AndOr,
    AndV,
    AndB,
    AndN,
    OrB,
    OrC,
    OrD,
    OrI,
    Thresh,
    Multi,
    Sortedmulti,
    MultiA,
    SortedmultiA,
    Pk,
    Pkh,
]
OPERATOR_NAMES = [cls.NAME for cls in OPERATORS]


class Wrapper(OneArg):
    ARGCLS = Miniscript
    # non-push opcodes added
    NOPS = 1

    @property
    def op(self):
        return type(self).__name__.lower()

    def __str__(self):
        # more wrappers follow
        if isinstance(self.arg, Wrapper):
            return self.op + str(self.arg)
        # we are the last wrapper
        return self.op + ":" + str(self.arg)

    def _keep(self, props, keep):
        # X's timelocks are always kept
        return props + _in_all(keep + "ghijk", self.arg.properties)

    def calc_ops(self):
        x = self.arg.ops
        return (self.NOPS + x[0], x[1], x[2])

    def calc_stack(self):
        return self.arg.stack


class A(Wrapper):
    # TOALTSTACK [X] FROMALTSTACK
    TYPE = "W"
    NOPS = 2

    def inner_compile(self):
        return b"\x6b" + self.carg + b"\x6c"

    def __len__(self):
        return len(self.arg) + 2

    def verify(self):
        super().verify()
        if self.arg.type != "B":
            raise MiniscriptError("a: X should be B")

    def calc_properties(self):
        return self._keep("x", "udfems")


class S(Wrapper):
    # SWAP [X]
    TYPE = "W"

    def inner_compile(self):
        return b"\x7c" + self.carg

    def __len__(self):
        return len(self.arg) + 1

    def verify(self):
        super().verify()
        if self.arg.type != "B":
            raise MiniscriptError("s: X should be B")
        if "o" not in self.arg.properties:
            raise MiniscriptError("s: X should be o")

    def calc_properties(self):
        return self._keep("", "udfemsx")


class C(Wrapper):
    # [X] CHECKSIG
    TYPE = "B"

    def inner_compile(self):
        return self.carg + b"\xac"

    def __len__(self):
        return len(self.arg) + 1

    def verify(self):
        super().verify()
        if self.arg.type != "K":
            raise MiniscriptError("c: X should be K")

    def calc_properties(self):
        return self._keep("us", "ondfem")

    def calc_stack(self):
        x = self.arg.stack
        return (_cat(x[0], CHECKSIG), _cat(x[1], CHECKSIG))


class T(Wrapper):
    # [X] 1
    TYPE = "B"

    def inner_compile(self):
        return self.carg + Number(1).compile()

    def __len__(self):
        return len(self.arg) + 1

    def verify(self):
        super().verify()
        if self.arg.type != "V":
            raise MiniscriptError("t: X must be of type V")

    def equivalent(self):
        return AndV(self.arg, JustOne(taproot=self.taproot), taproot=self.taproot)


class D(Wrapper):
    # DUP IF [X] ENDIF
    TYPE = "B"

    def inner_compile(self):
        return b"\x76\x63" + self.carg + b"\x68"

    def __len__(self):
        return len(self.arg) + 3

    def verify(self):
        super().verify()
        if self.arg.type != "V":
            raise MiniscriptError("d: X should be V")
        if "z" not in self.arg.properties:
            raise MiniscriptError("d: X should be z")

    def calc_properties(self):
        # u only in tapscript, where MINIMALIF is consensus
        # https://github.com/bitcoin/bitcoin/pull/24906
        props = self._keep("ndux" if self.taproot else "ndx", "ms")
        px = self.arg.properties
        if "z" in px:
            props += "o"
        if "f" in px:
            props += "e"
        return props

    def calc_ops(self):
        x = self.arg.ops
        return (3 + x[0], x[1], 0)

    def calc_stack(self):
        return (_cat(DUP, IF, self.arg.stack[0]), _cat(DUP, IF))


class V(Wrapper):
    # [X] VERIFY (or VERIFY version of last opcode in [X])
    TYPE = "V"

    def inner_compile(self):
        """Checks last check code and makes it verify"""
        compiled = self.carg
        if compiled[-1] in [0xAC, 0xAE, 0x9C, 0x87]:
            return compiled[:-1] + bytes([compiled[-1] + 1])
        return compiled + b"\x69"

    def verify(self):
        super().verify()
        if self.arg.type != "B":
            raise MiniscriptError("v: X should be B")

    def calc_properties(self):
        return self._keep("fx", "zonms")

    def calc_ops(self):
        # x: VERIFY can't merge with the last opcode
        x = self.arg.ops
        return (x[0] + int("x" in self.arg.properties), x[1], None)

    def calc_stack(self):
        return (_cat(self.arg.stack[0], VERIFY), None)


class J(Wrapper):
    # SIZE 0NOTEQUAL IF [X] ENDIF
    TYPE = "B"

    def inner_compile(self):
        return b"\x82\x92\x63" + self.carg + b"\x68"

    def verify(self):
        super().verify()
        if self.arg.type != "B":
            raise MiniscriptError("j: X should be B")
        if "n" not in self.arg.properties:
            raise MiniscriptError("j: X should be n")

    def calc_properties(self):
        props = self._keep("ndx", "oums")
        if "f" in self.arg.properties:
            props += "e"
        return props

    def calc_ops(self):
        x = self.arg.ops
        return (4 + x[0], x[1], 0)

    def calc_stack(self):
        head = _cat(SIZE, ZERO_NOT_EQUAL, IF)
        return (_cat(head, self.arg.stack[0]), head)


class N(Wrapper):
    # [X] 0NOTEQUAL
    TYPE = "B"

    def inner_compile(self):
        return self.carg + b"\x92"

    def __len__(self):
        return len(self.arg) + 1

    def verify(self):
        super().verify()
        if self.arg.type != "B":
            raise MiniscriptError("n: X should be B")

    def calc_properties(self):
        return self._keep("ux", "zondfems")


class L(Wrapper):
    # IF 0 ELSE [X] ENDIF
    TYPE = "B"

    def inner_compile(self):
        return b"\x63" + Number(0).compile() + b"\x67" + self.carg + b"\x68"

    def __len__(self):
        return len(self.arg) + 4

    def verify(self):
        # both are B, K, or V
        super().verify()
        if self.arg.type != "B":
            raise MiniscriptError("or_i: X and Z should be the same type")

    def equivalent(self):
        return OrI(JustZero(taproot=self.taproot), self.arg, taproot=self.taproot)


class U(L):
    # IF [X] ELSE 0 ENDIF
    def inner_compile(self):
        return b"\x63" + self.carg + b"\x67" + Number(0).compile() + b"\x68"

    def __len__(self):
        return len(self.arg) + 4

    def equivalent(self):
        return OrI(self.arg, JustZero(taproot=self.taproot), taproot=self.taproot)


WRAPPERS = [A, S, C, T, D, V, J, N, L, U]
WRAPPER_NAMES = [w.__name__.lower() for w in WRAPPERS]

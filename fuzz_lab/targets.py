"""Instrumented synthetic target parsers with intentionally planted bugs.

SAFETY: these parsers were written for this lab.  They parse in-memory byte
strings only -- no files, no network, no subprocesses.  The "crashes" are
ordinary Python exceptions (:class:`CrashError`) raised at deliberately
planted bug sites so a coverage-guided fuzzer has something to find.
Never point a fuzzer built from this code at software you do not own or
do not have explicit permission to test.

Planted bugs (also documented in README.md)
--------------------------------------------
TLV parser (``tlv``):
  * ``BUG-TLV-1`` -- a record of type 0xFF whose value starts with the
    magic bytes ``BUG!``.
  * ``BUG-TLV-2`` -- a record of type 0x7F, length exactly 0x10, whose
    first value byte is 0xAA and last value byte is 0xBB.

Expression parser (``expr``):
  * ``BUG-EXPR-1`` -- the literal ``1337`` used as the base of a ``^``
    (power) operation, e.g. ``1337^2``.
  * ``BUG-EXPR-2`` -- a parenthesised sub-expression nested 6+ levels deep
    that contains a division, e.g. ``((((((1/2))))))``.

Everything else malformed raises :class:`ParseError`, which the fuzzer
classifies as a graceful rejection, not a crash.
"""

from __future__ import annotations

from typing import Callable, Dict, List

from .coverage import hit


class ParseError(ValueError):
    """Input was rejected gracefully.  Not a crash."""


class CrashError(RuntimeError):
    """A planted bug was triggered.  ``bug_id`` identifies which one."""

    def __init__(self, bug_id: str, detail: str = "") -> None:
        super().__init__(f"{bug_id}: {detail}" if detail else bug_id)
        self.bug_id = bug_id


# --------------------------------------------------------------------------
# Target 1: TLV (type-length-value) record parser
# --------------------------------------------------------------------------
# Wire format: a sequence of records, each:
#   type   : 1 byte
#   length : 1 byte (length of value)
#   value  : `length` bytes
# Known types: 0x01 = UTF-8 text, 0x02 = big-endian unsigned int,
#              0x03 = nested TLV sequence, 0x7F / 0xFF = vendor extensions.

TLV_MAGIC = b"BUG!"


def parse_tlv(data: bytes, _depth: int = 0) -> List[dict]:
    hit("tlv:enter")
    if _depth > 4:
        hit("tlv:too_deep")
        raise ParseError("nesting too deep")
    records: List[dict] = []
    pos = 0
    while pos < len(data):
        hit("tlv:record")
        if pos + 2 > len(data):
            hit("tlv:truncated_header")
            raise ParseError("truncated record header")
        rtype, length = data[pos], data[pos + 1]
        value = data[pos + 2 : pos + 2 + length]
        if len(value) < length:
            hit("tlv:truncated_value")
            raise ParseError("truncated record value")
        pos += 2 + length

        if rtype == 0x01:
            hit("tlv:type_text")
            try:
                text = value.decode("utf-8")
            except UnicodeDecodeError as exc:
                hit("tlv:bad_utf8")
                raise ParseError("invalid utf-8 in text record") from exc
            records.append({"type": "text", "value": text})
        elif rtype == 0x02:
            hit("tlv:type_int")
            if length == 0:
                hit("tlv:empty_int")
                raise ParseError("int record with zero length")
            records.append(
                {"type": "int", "value": int.from_bytes(value, "big")}
            )
        elif rtype == 0x03:
            hit("tlv:type_nested")
            records.append(
                {"type": "nested", "value": parse_tlv(value, _depth + 1)}
            )
        elif rtype == 0xFF:
            hit("tlv:type_ff")
            if length >= 4:
                hit("tlv:ff_long")
                if value[:4] == TLV_MAGIC:
                    hit("tlv:bug1")
                    raise CrashError(
                        "BUG-TLV-1", "0xFF record with BUG! magic value"
                    )
                hit("tlv:ff_no_magic")
            records.append({"type": "vendor_ff", "value": value.hex()})
        elif rtype == 0x7F:
            hit("tlv:type_7f")
            if length == 0x10:
                hit("tlv:7f_len16")
                if value[0] == 0xAA:
                    hit("tlv:7f_aa")
                    if value[-1] == 0xBB:
                        hit("tlv:bug2")
                        raise CrashError(
                            "BUG-TLV-2", "0x7F/16 record framed by AA..BB"
                        )
            records.append({"type": "vendor_7f", "value": value.hex()})
        else:
            hit("tlv:unknown_type")
            raise ParseError(f"unknown record type 0x{rtype:02x}")
    hit("tlv:done")
    return records


# --------------------------------------------------------------------------
# Target 2: arithmetic expression parser (recursive descent)
# --------------------------------------------------------------------------
# Grammar:
#   expr   := term (('+' | '-') term)*
#   term   := factor (('*' | '/' | '%') factor)*
#   factor := base ('^' factor)?          -- right-associative power
#   base   := NUMBER | '(' expr ')' | '-' base
# Input is decoded as ASCII; non-ASCII bytes are a graceful rejection.


class _ExprParser:
    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0
        self.paren_depth = 0
        self.saw_division_at_depth = 0

    # -- token helpers ------------------------------------------------------
    def _peek(self) -> str:
        return self.text[self.pos] if self.pos < len(self.text) else ""

    def _skip_ws(self) -> None:
        while self._peek() and self._peek().isspace():
            self.pos += 1

    def _expect(self, ch: str) -> None:
        self._skip_ws()
        if self._peek() != ch:
            hit("expr:expected_mismatch")
            raise ParseError(f"expected {ch!r} at {self.pos}")
        self.pos += 1

    # -- grammar ------------------------------------------------------------
    def parse(self) -> float:
        hit("expr:enter")
        value = self._expr()
        self._skip_ws()
        if self.pos != len(self.text):
            hit("expr:trailing_garbage")
            raise ParseError("trailing characters after expression")
        hit("expr:done")
        return value

    def _expr(self) -> float:
        value = self._term()
        while True:
            self._skip_ws()
            op = self._peek()
            if op and op in "+-":
                hit(f"expr:op_{op}")
                self.pos += 1
                rhs = self._term()
                value = value + rhs if op == "+" else value - rhs
            else:
                return value

    def _term(self) -> float:
        value = self._factor()
        while True:
            self._skip_ws()
            op = self._peek()
            if op and op in "*/%":
                hit(f"expr:op_{op}")
                if op == "/":
                    self.saw_division_at_depth = max(
                        self.saw_division_at_depth, self.paren_depth
                    )
                    if self.paren_depth >= 6:
                        hit("expr:bug2")
                        raise CrashError(
                            "BUG-EXPR-2",
                            "division nested 6+ parentheses deep",
                        )
                self.pos += 1
                rhs = self._factor()
                if op == "*":
                    value = value * rhs
                elif op == "/":
                    if rhs == 0:
                        hit("expr:div_zero")
                        raise ParseError("division by zero")
                    value = value / rhs
                else:
                    if rhs == 0:
                        hit("expr:mod_zero")
                        raise ParseError("modulo by zero")
                    value = value % rhs
            else:
                return value

    def _factor(self) -> float:
        base, literal = self._base()
        self._skip_ws()
        if self._peek() == "^":
            hit("expr:op_^")
            if literal == 1337:
                hit("expr:bug1")
                raise CrashError("BUG-EXPR-1", "1337 used as power base")
            self.pos += 1
            exponent = self._factor()
            if abs(exponent) > 64:
                hit("expr:exponent_too_big")
                raise ParseError("exponent too large")
            try:
                return float(base) ** float(exponent)
            except (OverflowError, ZeroDivisionError) as exc:
                hit("expr:pow_error")
                raise ParseError("power overflow") from exc
        return base

    def _base(self):
        self._skip_ws()
        ch = self._peek()
        if ch == "(":
            hit("expr:paren")
            self.pos += 1
            self.paren_depth += 1
            if self.paren_depth > 32:
                hit("expr:paren_too_deep")
                raise ParseError("parentheses nested too deep")
            value = self._expr()
            self.paren_depth -= 1
            self._expect(")")
            return value, None
        if ch == "-":
            hit("expr:unary_minus")
            self.pos += 1
            value, _ = self._base()
            return -value, None
        if ch.isdigit():
            hit("expr:number")
            start = self.pos
            while self._peek().isdigit():
                self.pos += 1
            literal = int(self.text[start : self.pos])
            if literal == 1337:
                hit("expr:literal_1337")
            return float(literal), literal
        hit("expr:bad_token")
        raise ParseError(f"unexpected character {ch!r} at {self.pos}")


def parse_expr(data: bytes) -> float:
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        hit("expr:non_ascii")
        raise ParseError("expression must be ASCII") from exc
    if not text.strip():
        hit("expr:empty")
        raise ParseError("empty expression")
    return _ExprParser(text).parse()


# --------------------------------------------------------------------------
# Target registry: name -> (parser, seed corpus, dictionary)
# --------------------------------------------------------------------------

TargetFn = Callable[[bytes], object]

TARGETS: Dict[str, TargetFn] = {
    "tlv": parse_tlv,
    "expr": parse_expr,
}

# Seeds are valid (or near-valid) inputs that do NOT crash.  Note the
# near-misses: a 0xFF record one byte away from the magic, and 1336^2 --
# coverage guidance + dictionary mutation should close the last step.
SEEDS: Dict[str, List[bytes]] = {
    "tlv": [
        b"\x01\x05hello",
        b"\x02\x02\x01\x00",
        b"\x03\x05\x01\x03abc",
        b"\xff\x04BUG?",
        b"\x7f\x10\xaa" + b"\x00" * 14 + b"\xbc",
        b"\x01\x02hi\x02\x01\x2a",
    ],
    "expr": [
        b"1+2*3",
        b"(4+5)/3",
        b"1336^2",
        b"10%3- -2",
        b"(((((1/2)))))",
    ],
}

# Dictionary tokens: magic values / interesting fragments a real fuzzer
# would be given (or would learn).  Dictionary mutation inserts/overwrites
# with these, which is how magic-byte checks get passed in practice.
DICTIONARIES: Dict[str, List[bytes]] = {
    "tlv": [b"BUG!", b"\xff\x04BUG!", b"\xaa", b"\xbb", b"\x01\x05hello",
            b"\x7f\x10", b"\x03"],
    "expr": [b"1337", b"1337^", b"^", b"((((((", b"/", b"(", b")", b"**"],
}

PLANTED_BUGS: Dict[str, List[str]] = {
    "tlv": [
        "BUG-TLV-1: type 0xFF record whose value starts with b'BUG!'",
        "BUG-TLV-2: type 0x7F, length 0x10, value framed 0xAA..0xBB",
    ],
    "expr": [
        "BUG-EXPR-1: literal 1337 as base of '^' (e.g. 1337^2)",
        "BUG-EXPR-2: division inside 6+ nested parentheses",
    ],
}

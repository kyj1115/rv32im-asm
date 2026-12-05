"""RV32IM + Zicsr 어셈블러.

사용: python asm.py examples/asm_example1.s [-o out.bin]
출력: .bin (0x00010000 에 로드) 과 .lst
자체 검사: python asm.py --self-test
"""

import argparse
import os
import re
import sys
import tempfile
from pathlib import Path

# DE10-Lite SDRAM 끝 주소
SDRAM_END = 0x04000000

SYMBOL_PATTERN = r"[A-Za-z_.][A-Za-z0-9_.]*"
SYMBOL_RE = re.compile(SYMBOL_PATTERN)
MAX_EXPR_BITS = 4096
MAX_EXPR_DEPTH = 64


# ABI 이름의 순서가 곧 x0~x31 번호
ABI = ["zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2",
       "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5",
       "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7",
       "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6"]

REG = {name: i for i, name in enumerate(ABI)}
REG["fp"] = 8  # fp 는 s0 의 다른 이름
for i in range(32):
    REG[f"x{i}"] = i


class AsmError(Exception):
    pass


class UndefinedSymbol(AsmError):
    pass

def reg(name):
    name = name.strip()
    if name not in REG:
        raise AsmError(f"잘못된 레지스터: {name}")
    return REG[name]

# 이름 -> (funct7, funct3)
R_TYPE = {
    "add":    (0b0000000, 0b000), "sub":    (0b0100000, 0b000),
    "sll":    (0b0000000, 0b001), "slt":    (0b0000000, 0b010),
    "sltu":   (0b0000000, 0b011), "xor":    (0b0000000, 0b100),
    "srl":    (0b0000000, 0b101), "sra":    (0b0100000, 0b101),
    "or":     (0b0000000, 0b110), "and":    (0b0000000, 0b111),
    # M 확장: funct7 = 0000001
    "mul":    (0b0000001, 0b000), "mulh":   (0b0000001, 0b001),
    "mulhsu": (0b0000001, 0b010), "mulhu":  (0b0000001, 0b011),
    "div":    (0b0000001, 0b100), "divu":   (0b0000001, 0b101),
    "rem":    (0b0000001, 0b110), "remu":   (0b0000001, 0b111),
}


def enc_r(mnemonic, rd, rs1, rs2):
    funct7, funct3 = R_TYPE[mnemonic]
    return (funct7 << 25) | (reg(rs2) << 20) | (reg(rs1) << 15) \
        | (funct3 << 12) | (reg(rd) << 7) | 0b0110011

def check_imm(value, bits, what="즉시값"):
    lo, hi = -(1 << (bits - 1)), (1 << (bits - 1)) - 1
    if not (lo <= value <= hi):
        raise AsmError(f"{what} 범위 초과: {value} (허용 {lo}~{hi})")
    return value


# 즉시값 연산 (opcode 0010011): 이름 -> funct3
I_ALU = {"addi": 0b000, "slti": 0b010, "sltiu": 0b011, "xori": 0b100, "ori": 0b110, "andi": 0b111}
# 시프트 즉시값: 이름 -> (funct7, funct3)
I_SHIFT = {"slli": (0b0000000, 0b001), "srli": (0b0000000, 0b101), "srai": (0b0100000, 0b101)}
# 로드 (opcode 0000011): 이름 -> funct3
I_LOAD = {"lb": 0b000, "lh": 0b001, "lw": 0b010, "lbu": 0b100, "lhu": 0b101}


def _i_raw(imm12, rs1, funct3, rd, opcode):
    return ((imm12 & 0xFFF) << 20) | (reg(rs1) << 15) \
        | (funct3 << 12) | (reg(rd) << 7) | opcode


def enc_i(mnemonic, rd, rs1, imm):
    if mnemonic in I_ALU:
        check_imm(imm, 12)
        return _i_raw(imm, rs1, I_ALU[mnemonic], rd, 0b0010011)
    if mnemonic in I_SHIFT:
        if not (0 <= imm <= 31):
            raise AsmError(f"shamt 범위 초과: {imm} (허용 0~31)")
        funct7, funct3 = I_SHIFT[mnemonic]
        return _i_raw((funct7 << 5) | imm, rs1, funct3, rd, 0b0010011)
    if mnemonic in I_LOAD:
        check_imm(imm, 12)
        return _i_raw(imm, rs1, I_LOAD[mnemonic], rd, 0b0000011)
    if mnemonic == "jalr":
        check_imm(imm, 12)
        return _i_raw(imm, rs1, 0b000, rd, 0b1100111)
    raise AsmError(f"알 수 없는 I-type 명령: {mnemonic}")

# 스토어 (opcode 0100011): 이름 -> funct3
S_TYPE = {"sb": 0b000, "sh": 0b001, "sw": 0b010}
# 분기 (opcode 1100011): 이름 -> funct3
B_TYPE = {"beq": 0b000, "bne": 0b001, "blt": 0b100, "bge": 0b101, "bltu": 0b110, "bgeu": 0b111}


def enc_s(mnemonic, rs2, rs1, imm):
    check_imm(imm, 12)
    imm &= 0xFFF
    return ((imm >> 5) << 25) | (reg(rs2) << 20) | (reg(rs1) << 15) \
        | (S_TYPE[mnemonic] << 12) | ((imm & 0x1F) << 7) | 0b0100011


def enc_b(mnemonic, rs1, rs2, offset):
    """offset = 라벨 주소 - 이 명령의 PC"""
    if offset % 2 != 0:
        raise AsmError(f"분기 오프셋이 홀수: {offset}")
    if not (-4096 <= offset <= 4094):
        raise AsmError(f"분기 거리 초과: {offset} (허용 -4096~4094)")
    o = offset & 0x1FFF
    return (((o >> 12) & 1) << 31) | (((o >> 5) & 0x3F) << 25) \
        | (reg(rs2) << 20) | (reg(rs1) << 15) | (B_TYPE[mnemonic] << 12) \
        | (((o >> 1) & 0xF) << 8) | (((o >> 11) & 1) << 7) | 0b1100011

def enc_u(mnemonic, rd, imm20):
    if not (-0x80000 <= imm20 <= 0xFFFFF):
        raise AsmError(f"imm20 범위 초과: {imm20}")
    opcode = {"lui": 0b0110111, "auipc": 0b0010111}[mnemonic]
    return ((imm20 & 0xFFFFF) << 12) | (reg(rd) << 7) | opcode


def enc_j(rd, offset):
    """offset = 라벨 주소 - 이 명령의 PC"""
    if offset % 2 != 0:
        raise AsmError(f"jal 오프셋이 홀수: {offset}")
    if not (-(1 << 20) <= offset <= (1 << 20) - 2):
        raise AsmError(f"jal 거리 초과: {offset} (허용 ±1 MiB)")
    o = offset & 0x1FFFFF
    return (((o >> 20) & 1) << 31) | (((o >> 1) & 0x3FF) << 21) \
        | (((o >> 11) & 1) << 20) | (((o >> 12) & 0xFF) << 12) \
        | (reg(rd) << 7) | 0b1101111


# 인자 없는 고정 인코딩
FIXED = {"ecall": 0x00000073, "ebreak": 0x00100073, "fence": 0x0FF0000F, "mret": 0x30200073, "wfi": 0x10500073}

# CSR 이름 -> 번호
CSR_NAMES = {"mstatus": 0x300, "mie": 0x304, "mtvec": 0x305,
             "mscratch": 0x340, "mepc": 0x341, "mcause": 0x342,
             "mtval": 0x343, "mip": 0x344, "mhartid": 0xF14}
# CSR 명령: 이름 -> (funct3, 마지막 피연산자가 즉시값인지)
CSR_OPS = {"csrrw": (0b001, False), "csrrs": (0b010, False),
           "csrrc": (0b011, False), "csrrwi": (0b101, True),
           "csrrsi": (0b110, True), "csrrci": (0b111, True)}


def csr_num(csr):
    if isinstance(csr, str):
        if csr in CSR_NAMES:
            return CSR_NAMES[csr]
        raise AsmError(f"알 수 없는 CSR: {csr}")
    if not (0 <= csr <= 0xFFF):
        raise AsmError(f"CSR 번호 범위 초과: {csr}")
    return csr


def enc_csr(mnemonic, rd, csr, src):
    funct3, is_imm = CSR_OPS[mnemonic]
    if is_imm:
        if not (0 <= src <= 31):
            raise AsmError(f"CSR 즉시값 범위 초과: {src} (허용 0~31)")
        rs1 = src
    else:
        rs1 = reg(src)
    return (csr_num(csr) << 20) | (rs1 << 15) | (funct3 << 12) \
        | (reg(rd) << 7) | 0b1110011

def strip_comment(line):
    out, quote, i = [], None, 0
    while i < len(line):
        c = line[i]
        if quote:
            out.append(c)
            if c == '\\':
                if i + 1 >= len(line):
                    raise AsmError("문자열/문자 상수 끝의 이스케이프가 완성되지 않음")
                out.append(line[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
        else:
            if c == '#':
                break
            if c in '\"\'':
                quote = c
            out.append(c)
        i += 1
    if quote is not None:
        raise AsmError(f"닫히지 않은 따옴표: {quote}")
    return ''.join(out)


def split_operands(s):
    ops, cur, quote, i = [], [], None, 0
    while i < len(s):
        c = s[i]
        if quote:
            cur.append(c)
            if c == '\\':
                if i + 1 >= len(s):
                    raise AsmError("피연산자 끝의 이스케이프가 완성되지 않음")
                cur.append(s[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in '\"\'':
            quote = c
            cur.append(c)
        elif c == ',':
            op = ''.join(cur).strip()
            if not op:
                raise AsmError("쉼표 앞에 빈 피연산자가 있음")
            ops.append(op)
            cur = []
        else:
            cur.append(c)
        i += 1
    if quote is not None:
        raise AsmError(f"닫히지 않은 따옴표: {quote}")
    last = ''.join(cur).strip()
    if last:
        ops.append(last)
    elif ops:
        raise AsmError("마지막 쉼표 뒤에 피연산자가 없음")
    return ops


LABEL_RE = re.compile(r'^\s*(' + SYMBOL_PATTERN + r')\s*:')


def parse_line(line):
    """-> (라벨 목록, 명령/지시어 또는 None, 피연산자 목록)"""
    s = strip_comment(line).strip()
    labels = []
    while True:
        m = LABEL_RE.match(s)
        if not m:
            break
        labels.append(m.group(1))
        s = s[m.end():].strip()
    if not s:
        return labels, None, []
    parts = s.split(None, 1)
    ops = split_operands(parts[1]) if len(parts) > 1 else []
    return labels, parts[0].lower(), ops


ESC = {'n': 10, 't': 9, 'r': 13, 'b' : 8, '0': 0, '\\': 92, "'": 39, '"': 34}
TOKEN_RE = re.compile(
    r"\s*(0[xX][0-9a-fA-F]+|0[bB][01]+|[0-9]+|'(?:\\.|[^\\'\r\n])'|"
    + SYMBOL_PATTERN + r"|<<|>>|[-+*/()|&^~])")


def parse_char(tok):
    if len(tok) < 3 or tok[0] != "'" or tok[-1] != "'":
        raise AsmError(f"잘못된 문자 상수: {tok}")
    body = tok[1:-1]
    if body.startswith('\\'):
        if len(body) != 2 or body[1] not in ESC:
            raise AsmError(f"알 수 없는 이스케이프: {tok}")
        return ESC[body[1]]
    if len(body) != 1 or body in ("'", '\r', '\n'):
        raise AsmError(f"문자 상수에는 문자 하나만 쓸 수 있음: {tok}")
    return ord(body)


def tdiv(a, b):
    if b == 0:
        raise AsmError("0으로 나눌 수 없음")
    q = abs(a) // abs(b)
    return q if (a < 0) == (b < 0) else -q


def eval_expr(text, symbols):
    text = text.strip()
    if not text:
        raise AsmError("빈 값")
    tokens, pos = [], 0
    while pos < len(text):
        m = TOKEN_RE.match(text, pos)
        if not m:
            raise AsmError(f"잘못된 표현식: {text}")
        tokens.append(m.group(1))
        pos = m.end()
    idx, depth = 0, 0

    def checked(v):
        if not isinstance(v, int):
            raise AsmError("표현식에는 정수 값만 사용할 수 있음")
        if v.bit_length() > MAX_EXPR_BITS:
            raise AsmError(f"표현식의 중간값이 너무 큼 (최대 {MAX_EXPR_BITS}비트)")
        return v

    def peek():
        return tokens[idx] if idx < len(tokens) else None

    def take():
        nonlocal idx
        t = peek()
        idx += 1
        return t

    def atom():
        nonlocal depth
        depth += 1
        try:
            if depth > MAX_EXPR_DEPTH:
                raise AsmError(f"표현식 중첩이 너무 깊음 (최대 {MAX_EXPR_DEPTH}단계)")
            t = take()
            if t is None:
                raise AsmError(f"표현식이 끝남: {text}")
            if t == '(':
                v = expr()
                if take() != ')':
                    raise AsmError(f"괄호 짝 오류: {text}")
                return v
            if t == '-':
                return checked(-atom())
            if t == '+':
                return atom()
            if t == '~':
                return checked(~atom())
            if t.startswith("'"):
                return checked(parse_char(t))
            if t[0] in '0123456789':
                if t[:2].lower() == '0x':
                    return checked(int(t, 16))
                if t[:2].lower() == '0b':
                    return checked(int(t, 2))
                return checked(int(t, 10))
            if SYMBOL_RE.fullmatch(t):
                if t in symbols:
                    return checked(symbols[t])
                # li 에서 전방 참조를 구분하려고 따로 둔 예외
                raise UndefinedSymbol(f"미정의 심볼: {t}")
            raise AsmError(f"표현식에서 값이 올 자리에 잘못된 기호가 있음: {t}")
        finally:
            depth -= 1

    def term():
        v = atom()
        while peek() in ('*', '/'):
            op = take()
            rhs = atom()
            v = checked(v * rhs if op == '*' else tdiv(v, rhs))
        return v

    def add():
        v = term()
        while peek() in ('+', '-'):
            op = take()
            rhs = term()
            v = checked(v + rhs if op == '+' else v - rhs)
        return v

    def shift():
        v = add()
        while peek() in ('<<', '>>'):
            op = take()
            count = add()
            if count < 0:
                raise AsmError(f"시프트 횟수가 음수: {count}")
            if op == '<<':
                if v and v.bit_length() + count > MAX_EXPR_BITS:
                    raise AsmError(f"시프트 결과가 너무 큼 (최대 {MAX_EXPR_BITS}비트)")
                v = checked(v << count) if v else 0
            elif count >= v.bit_length():
                # 큰 시프트는 부호만 남음
                v = -1 if v < 0 else 0
            else:
                v = checked(v >> count)
        return v

    def band():
        v = shift()
        while peek() == '&':
            take()
            v = checked(v & shift())
        return v

    def bxor():
        v = band()
        while peek() == '^':
            take()
            v = checked(v ^ band())
        return v

    def expr():
        v = bxor()
        while peek() == '|':
            take()
            v = checked(v | bxor())
        return v

    try:
        v = expr()
        if peek() is not None:
            raise AsmError(f"표현식 뒤에 남는 내용: {text}")
        return v
    except (ValueError, OverflowError) as e:
        raise AsmError(f"정수 표현식을 계산할 수 없음: {text}") from e
    except RecursionError as e:
        raise AsmError("표현식 중첩이 너무 깊음") from e


MEM_RE = re.compile(r'^(.*)\(\s*([A-Za-z][A-Za-z0-9_]*)\s*\)$')


def parse_mem(op, symbols):
    m = MEM_RE.fullmatch(op.strip())
    if not m:
        raise AsmError(f"잘못된 메모리 피연산자: {op}")
    imm_txt, rs1 = m.group(1).strip(), m.group(2)
    reg(rs1)
    return (eval_expr(imm_txt, symbols) if imm_txt else 0), rs1


# Pass 1: 주소 배정

TEXT_START = 0x00010000
STACK_TOP = 0x00040000
PREDEFINED = ("TEXT_START", "_data_start", "_bss_start", "_bss_end", "_stack_top")

BASE_MNEMONICS = (set(R_TYPE) | set(I_ALU) | set(I_SHIFT) | set(I_LOAD) | {"jalr"}
                  | set(S_TYPE) | set(B_TYPE) | {"lui", "auipc", "jal"}
                  | set(FIXED) | set(CSR_OPS))
PSEUDO = {"li", "la", "mv", "nop", "not", "neg", "j", "jr", "call", "ret",
          "beqz", "bnez", "bgt", "ble", "bgtu", "bleu",
          "csrr", "csrw", "csrsi", "csrci",
          "csrs", "bgtz", "bltz"}  # 예제에서 쓰는 추가 가상 명령
DATA_DIRS = {".byte": 1, ".half": 2, ".word": 4}


def align_up(x, n):
    return (x + n - 1) // n * n


def to_s32(v):
    """0xFFFFFFFF -> -1"""
    if not (-(1 << 31) <= v <= (1 << 32) - 1):
        raise AsmError(f"32비트 범위 초과: {v}")
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v & 0x80000000 else v


def parse_string(tok):
    tok = tok.strip()
    if not tok or tok[0] != '"':
        raise AsmError(f"문자열이 아님: {tok}")
    out, i = bytearray(), 1
    while i < len(tok):
        c = tok[i]
        if c == '"':
            if tok[i + 1:].strip():
                raise AsmError(f"닫는 따옴표 뒤에 불필요한 내용이 있음: {tok}")
            return bytes(out)
        if c == '\\':
            i += 1
            if i >= len(tok) or tok[i] not in ESC:
                raise AsmError(f"알 수 없거나 완성되지 않은 이스케이프: {tok}")
            out.append(ESC[tok[i]])
        else:
            if c in ('\r', '\n'):
                raise AsmError("문자열 내부 줄바꿈은 \\n 또는 \\r로 표현해야 함")
            out += c.encode("utf-8")
        i += 1
    raise AsmError(f"닫히지 않은 문자열: {tok}")


class Item:
    def __init__(self, sec, off, size, lineno, text, mn, ops):
        self.sec, self.off, self.size = sec, off, size
        self.lineno, self.text, self.mn, self.ops = lineno, text, mn, ops


class Program:
    def __init__(self):
        self.items = []
        self.section_items = {"text": [], "data": [], "bss": []}
        self.labels = {}  # 이름 -> (영역, 오프셋)
        self.label_slots = {}  # 이름 -> (영역, 영역 안 항목 인덱스)
        self.equs = {}
        self.globals = set()
        self.global_lines = {}
        self.errors = []
        self.warnings = []
        self.size = {"text": 0, "data": 0, "bss": 0}
        self.base = {}
        self.symbols = {}


def is_defined(prog, name):
    return name in prog.labels or name in prog.equs or name in PREDEFINED


def known_symbols(prog):
    s = {"TEXT_START": TEXT_START, "_stack_top": STACK_TOP}
    s.update(prog.equs)
    return s


def li_size(prog, ops):
    """12비트에 들어가면 4바이트, 아니면 8바이트"""
    if len(ops) != 2:
        raise AsmError("li 는 피연산자가 2개 필요: li rd, imm")
    try:
        v = to_s32(eval_expr(ops[1], known_symbols(prog)))
    except UndefinedSymbol:
        return 8  # 라벨 등 아직 모르는 값
    return 4 if -2048 <= v <= 2047 else 8


def instr_size(prog, mn, ops):
    if mn == "li":
        return li_size(prog, ops)
    if mn == "la":
        return 8
    if mn in BASE_MNEMONICS or mn in PSEUDO:
        return 4
    raise AsmError(f"지원하지 않는 명령: {mn}")


def directive_size(prog, sec, off, mn, ops, base=0):
    if mn in DATA_DIRS:
        if sec == "bss":
            raise AsmError(f"{mn}는 .bss에서 쓸 수 없음 (.space/.align만 허용)")
        if not ops:
            raise AsmError(f"{mn}에 값이 필요함")
        return DATA_DIRS[mn] * len(ops)
    if mn in (".ascii", ".asciz"):
        if sec == "bss":
            raise AsmError(f"{mn}는 .bss에서 쓸 수 없음 (.space/.align만 허용)")
        if not ops:
            raise AsmError(f"{mn}에 문자열이 필요함")
        n = sum(len(parse_string(o)) for o in ops)
        return n + (len(ops) if mn == ".asciz" else 0)
    if mn == ".space":
        need(mn, ops, 1)
        n = eval_expr(ops[0], known_symbols(prog))
        if not (0 <= n <= SDRAM_END):
            raise AsmError(f".space 크기 범위 오류: {n} (허용 0~{SDRAM_END})")
        return n
    if mn == ".align":
        need(mn, ops, 1)
        k = eval_expr(ops[0], known_symbols(prog))
        if not (0 <= k <= 31):
            raise AsmError(f".align 값 범위 오류: {k} (RV32에서 허용 0~31)")
        boundary = 1 << k
        return (-(base + off)) % boundary
    raise AsmError(f"지원하지 않는 지시어: {mn}")


def pass1(lines):
    """라벨, 상수, 영역별 항목을 기록한다 (주소는 layout 에서 확정)"""
    prog = Program()
    sec = "text"
    for lineno, text in enumerate(lines, 1):
        try:
            labels, mn, ops = parse_line(text)
            for name in labels:
                if is_defined(prog, name):
                    raise AsmError(f"중복 정의된 심볼: {name}")
                prog.labels[name] = (sec, prog.size[sec])
                prog.label_slots[name] = (sec, len(prog.section_items[sec]))
            if mn is None:
                continue
            if mn in (".text", ".data", ".bss"):
                need(mn, ops, 0)
                sec = mn[1:]
                continue
            if mn in (".globl", ".global"):
                if not ops:
                    raise AsmError(f"{mn}에 심볼 이름이 필요함")
                for name in ops:
                    if not SYMBOL_RE.fullmatch(name):
                        raise AsmError(f"잘못된 전역 심볼 이름: {name}")
                prog.globals.update(ops)
                for name in ops:
                    prog.global_lines.setdefault(name, (lineno, text.strip()))
                continue
            if mn == ".equ":
                need(mn, ops, 2)
                name = ops[0]
                if not SYMBOL_RE.fullmatch(name):
                    raise AsmError(f"잘못된 이름: {name}")
                if is_defined(prog, name):
                    raise AsmError(f"재정의 불가: {name}")
                prog.equs[name] = eval_expr(ops[1], known_symbols(prog))
                continue
            off = prog.size[sec]
            if mn.startswith("."):
                size = directive_size(prog, sec, off, mn, ops)
            else:
                if sec != "text":
                    raise AsmError("명령은 .text 영역에만 쓸 수 있음")
                size = instr_size(prog, mn, ops)
            item = Item(sec, off, size, lineno, text.rstrip(), mn, ops)
            prog.items.append(item)
            prog.section_items[sec].append(item)
            prog.size[sec] += size
        except AsmError as e:
            prog.errors.append((lineno, str(e), text.strip()))
    return prog


def layout(prog):
    """영역 시작 주소와 라벨의 최종 주소를 계산한다"""
    prog.base = {}
    prog.warnings = []
    slots = {"text": {}, "data": {}, "bss": {}}
    for name, (sec, index) in prog.label_slots.items():
        slots[sec].setdefault(index, []).append(name)

    previous_end = TEXT_START
    for sec in ("text", "data", "bss"):
        base = TEXT_START if sec == "text" else align_up(previous_end, 16)
        prog.base[sec] = base
        off = 0
        items = prog.section_items[sec]
        for index, item in enumerate(items):
            for name in slots[sec].get(index, ()):
                prog.labels[name] = (sec, off)
            item.off = off
            try:
                if item.mn.startswith("."):
                    size = directive_size(prog, sec, off, item.mn, item.ops, base)
                else:
                    if (base + off) % 4:
                        raise AsmError("명령 주소는 4바이트 정렬이어야 함 (.align 2 사용)")
                    size = instr_size(prog, item.mn, item.ops)
                if base + off + size > SDRAM_END:
                    raise AsmError(
                        f"영역이 대상 보드 SDRAM 범위를 넘음: "
                        f"끝 주소 0x{base + off + size:X}, 상한 0x{SDRAM_END:X}")
                item.size = size
                if item.mn in (".half", ".word"):
                    width = DATA_DIRS[item.mn]
                    if (base + off) % width:
                        prog.warnings.append((item.lineno,
                            f"{item.mn} 주소 0x{base + off:08X}가 {width}의 배수가 아님"))
                off += size
            except AsmError as e:
                prog.errors.append((item.lineno, str(e), item.text.strip()))
                # 오류가 있어도 다른 오류를 찾으려고 크기 0으로 두고 계속
                item.size = 0
        for name in slots[sec].get(len(items), ()):
            prog.labels[name] = (sec, off)
        prog.size[sec] = off
        previous_end = base + off

    sym = {"TEXT_START": TEXT_START, "_data_start": prog.base["data"],
           "_bss_start": prog.base["bss"], "_bss_end": previous_end,
           "_stack_top": STACK_TOP}
    sym.update(prog.equs)
    for name, (sec, off) in prog.labels.items():
        sym[name] = prog.base[sec] + off
    prog.symbols = sym
    if previous_end > STACK_TOP:
        # 줄 번호 0 = 줄과 무관한 경고
        prog.warnings.append((0, f"프로그램 끝(_bss_end=0x{previous_end:X})이 "
                                 f"_stack_top(0x{STACK_TOP:X})을 넘어 스택과 겹칠 수 있음"))
    for name in sorted(prog.globals):
        if name not in sym:
            # 링커가 없어서 .globl 은 표시일 뿐이므로 경고만
            lineno, _ = prog.global_lines[name]
            prog.warnings.append((lineno, f"정의되지 않은 전역 심볼: {name}"))


# Pass 2: 인코딩과 출력

PSEUDO |= {"csrc", "csrwi", "blez", "bgez"}  # 추가 가상 명령


def need(mn, ops, n):
    if len(ops) != n:
        raise AsmError(f"{mn}: 피연산자 {n}개 필요 (현재 {len(ops)}개)")


def csr_operand(op, sym):
    op = op.strip()
    return CSR_NAMES[op] if op in CSR_NAMES else eval_expr(op, sym)


def emit_instr(mn, ops, pc, size, sym, address_symbols=None,
               numeric_targets="relative"):
    """명령 한 줄 -> 기계어 목록 (가상 명령은 여러 개)"""
    def val(i):
        return eval_expr(ops[i], sym)

    def target_offset(i):
        return branch_offset(ops[i], pc, sym, address_symbols, numeric_targets)

    # 실제 명령
    if mn in R_TYPE:
        need(mn, ops, 3)
        return [enc_r(mn, ops[0], ops[1], ops[2])]
    if mn in I_ALU or mn in I_SHIFT:
        need(mn, ops, 3)
        return [enc_i(mn, ops[0], ops[1], val(2))]
    if mn in I_LOAD:
        need(mn, ops, 2)
        imm, rs1 = parse_mem(ops[1], sym)
        return [enc_i(mn, ops[0], rs1, imm)]
    if mn == "jalr":
        if len(ops) == 1:  # jalr rs
            return [enc_i("jalr", "ra", ops[0], 0)]
        if len(ops) == 2:  # jalr rd, imm(rs1)
            imm, rs1 = parse_mem(ops[1], sym)
            return [enc_i("jalr", ops[0], rs1, imm)]
        need(mn, ops, 3)  # jalr rd, rs1, imm
        return [enc_i("jalr", ops[0], ops[1], val(2))]
    if mn in S_TYPE:
        need(mn, ops, 2)
        imm, rs1 = parse_mem(ops[1], sym)
        return [enc_s(mn, ops[0], rs1, imm)]
    if mn in B_TYPE:
        need(mn, ops, 3)
        return [enc_b(mn, ops[0], ops[1], target_offset(2))]
    if mn in ("lui", "auipc"):
        need(mn, ops, 2)
        return [enc_u(mn, ops[0], val(1))]
    if mn == "jal":
        if len(ops) == 1:  # jal label -> jal ra, label
            return [enc_j("ra", target_offset(0))]
        need(mn, ops, 2)
        return [enc_j(ops[0], target_offset(1))]
    if mn in FIXED:
        need(mn, ops, 0)
        return [FIXED[mn]]
    if mn in CSR_OPS:
        need(mn, ops, 3)
        src = val(2) if CSR_OPS[mn][1] else ops[2]
        return [enc_csr(mn, ops[0], csr_operand(ops[1], sym), src)]

    # 가상 명령
    if mn == "nop":
        need(mn, ops, 0)
        return [enc_i("addi", "zero", "zero", 0)]
    if mn == "li":
        need(mn, ops, 2)
        v = to_s32(val(1))
        if size == 4:  # Pass 1 에서 1명령으로 정해짐
            return [enc_i("addi", ops[0], "zero", v)]
        hi = (v + 0x800) >> 12  # 하위 12비트 부호 확장 보정
        lo = v - (hi << 12)
        return [enc_u("lui", ops[0], hi), enc_i("addi", ops[0], ops[0], lo)]
    if mn == "la":
        need(mn, ops, 2)
        delta = val(1) - pc  # pc = auipc 명령의 주소
        hi = (delta + 0x800) >> 12
        lo = delta - (hi << 12)
        return [enc_u("auipc", ops[0], hi), enc_i("addi", ops[0], ops[0], lo)]
    if mn == "mv":
        need(mn, ops, 2)
        return [enc_i("addi", ops[0], ops[1], 0)]
    if mn == "not":
        need(mn, ops, 2)
        return [enc_i("xori", ops[0], ops[1], -1)]
    if mn == "neg":
        need(mn, ops, 2)
        return [enc_r("sub", ops[0], "zero", ops[1])]
    if mn == "j":
        need(mn, ops, 1)
        return [enc_j("zero", target_offset(0))]
    if mn == "jr":
        need(mn, ops, 1)
        return [enc_i("jalr", "zero", ops[0], 0)]
    if mn == "call":
        need(mn, ops, 1)
        return [enc_j("ra", target_offset(0))]
    if mn == "ret":
        need(mn, ops, 0)
        return [enc_i("jalr", "zero", "ra", 0)]
    if mn in ("beqz", "bnez"):
        need(mn, ops, 2)
        return [enc_b("beq" if mn == "beqz" else "bne", ops[0], "zero", target_offset(1))]
    if mn in ("bgt", "ble", "bgtu", "bleu"):  # 피연산자 순서를 바꾼다
        need(mn, ops, 3)
        real = {"bgt": "blt", "ble": "bge", "bgtu": "bltu", "bleu": "bgeu"}[mn]
        return [enc_b(real, ops[1], ops[0], target_offset(2))]
    if mn in ("bgtz", "bltz", "blez", "bgez"):
        need(mn, ops, 2)
        off = target_offset(1)
        if mn == "bgtz":
            return [enc_b("blt", "zero", ops[0], off)]
        if mn == "bltz":
            return [enc_b("blt", ops[0], "zero", off)]
        if mn == "blez":
            return [enc_b("bge", "zero", ops[0], off)]
        return [enc_b("bge", ops[0], "zero", off)]
    if mn == "csrr":
        need(mn, ops, 2)
        return [enc_csr("csrrs", ops[0], csr_operand(ops[1], sym), "zero")]
    if mn in ("csrw", "csrs", "csrc"):
        need(mn, ops, 2)
        real = {"csrw": "csrrw", "csrs": "csrrs", "csrc": "csrrc"}[mn]
        return [enc_csr(real, "zero", csr_operand(ops[0], sym), ops[1])]
    if mn in ("csrwi", "csrsi", "csrci"):
        need(mn, ops, 2)
        real = {"csrwi": "csrrwi", "csrsi": "csrrsi", "csrci": "csrrci"}[mn]
        return [enc_csr(real, "zero", csr_operand(ops[0], sym), val(1))]
    raise AsmError(f"지원하지 않는 명령: {mn}")


def emit_directive(mn, ops, size, sym):
    if mn in DATA_DIRS:
        n = DATA_DIRS[mn]
        lo, hi = {1: (-128, 255), 2: (-32768, 65535), 4: (-(1 << 31), (1 << 32) - 1)}[n]
        out = bytearray()
        for op in ops:
            v = eval_expr(op, sym)
            if not (lo <= v <= hi):
                raise AsmError(f"{mn} 값 범위 초과: {v} (허용 {lo}~{hi})")
            out += (v & ((1 << (8 * n)) - 1)).to_bytes(n, "little")
        return bytes(out)
    if mn in (".ascii", ".asciz"):
        out = bytearray()
        for op in ops:
            out += parse_string(op)
            if mn == ".asciz":
                out.append(0)
        return bytes(out)
    return bytes(size)  # .space / .align : 0 으로 채움


def hex_rows(addr, data, mn, src):
    if mn in (".space", ".align") and len(data) > 4:
        return [(addr, f"00 x{len(data)}", src)]
    if not data:
        return [(addr, "", src)]
    rows = []
    for i in range(0, len(data), 4):
        chunk = data[i:i + 4]
        if (mn == ".word" or not mn.startswith(".")) and len(chunk) == 4:
            h = f"{int.from_bytes(chunk, 'little'):08X}"  # 워드는 값으로
        else:
            h = chunk.hex().upper()  # 바이트는 메모리 순서로
        rows.append((addr + i, h, src if i == 0 else ""))
    return rows


def pass2(prog, numeric_targets="relative"):
    sym = prog.symbols
    address_symbols = set(prog.labels) | set(PREDEFINED)
    sec_bytes = {"text": bytearray(), "data": bytearray()}
    rows = {"text": [], "data": [], "bss": []}
    for it in prog.items:
        addr = prog.base[it.sec] + it.off
        src = it.text.strip()
        if it.sec == "bss":
            rows["bss"].append((addr, f"(bss {it.size})", src))
            continue
        try:
            if it.mn.startswith("."):
                data = emit_directive(it.mn, it.ops, it.size, sym)
            else:
                words = emit_instr(it.mn, it.ops, addr, it.size, sym,
                                   address_symbols=address_symbols,
                                   numeric_targets=numeric_targets)
                data = b"".join(w.to_bytes(4, "little") for w in words)
            if len(data) != it.size:
                raise AsmError(f"크기 불일치: 배치 {it.size}바이트, 인코딩 {len(data)}바이트")
        except AsmError as e:
            prog.errors.append((it.lineno, str(e), src))
            continue
        sec_bytes[it.sec] += data
        rows[it.sec] += hex_rows(addr, data, it.mn, src)
    return sec_bytes, rows


def symbol_table(prog):
    out = ["SYMBOLS"]
    kind = {"text": "T", "data": "D", "bss": "B"}
    for name, (sec, off) in sorted(prog.labels.items(), key=lambda kv: prog.symbols[kv[0]]):
        g = " G" if name in prog.globals else ""
        out.append(f"{name:<20}{prog.symbols[name]:08X} {kind[sec]}{g}")
    for name in sorted(set(prog.equs) | set(PREDEFINED)):
        out.append(f"{name:<20}{prog.symbols[name] & 0xFFFFFFFF:08X} =")
    return out


def write_outputs(prog, base_path, sec_bytes, rows):
    return _write_output_files(prog, sec_bytes, rows,
                               str(base_path) + ".bin", str(base_path) + ".lst")


def read_source(path):
    with open(path, encoding="utf-8-sig") as f:
        return f.read().splitlines()


def report_errors(prog, path=None):
    for lineno, msg, src in sorted(prog.errors):
        location = f"{path}:{lineno}" if path is not None else f"줄 {lineno}"
        print(f"오류 {location}: {msg}\n    {src}", file=sys.stderr)
    print(f"오류 {len(prog.errors)}개 - 새 .bin/.lst를 생성하지 않았습니다.", file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="RV32IM + CSR 어셈블러: .s -> raw .bin / .lst (로드 주소 0x10000)")
    parser.add_argument("source", nargs="?", help="UTF-8 어셈블리 소스 파일")
    parser.add_argument("-o", "--output", metavar="FILE.bin", help="출력 바이너리 경로")
    parser.add_argument("--no-list", action="store_true", help=".lst 파일 생성을 생략")
    parser.add_argument("--numeric-targets", choices=("relative", "absolute"), default="relative",
        help="숫자/.equ 분기·점프 대상 해석 (기본 relative, 예전 방식은 absolute)")
    parser.add_argument("--self-test", action="store_true", help="파일 안에 포함된 회귀 검증 실행")
    args = parser.parse_args(argv)
    if args.self_test:
        if args.source or args.output:
            parser.error("--self-test는 입력 파일 및 -o와 함께 사용하지 않음")
        return run_self_tests()
    if not args.source:
        parser.print_help()
        return 2

    source = Path(args.source)
    if args.output:
        bin_path = Path(args.output)
    elif source.suffix.lower() == ".s":
        bin_path = source.with_suffix(".bin")
    else:
        bin_path = Path(str(source) + ".bin")
    lst_path = bin_path.with_suffix(".lst")
    output_paths = [bin_path, lst_path]
    try:
        if source.resolve() in (bin_path.resolve(), lst_path.resolve()):
            raise AsmError("입력 소스와 출력 파일 경로가 같음")
        if Path(__file__).resolve() in (bin_path.resolve(), lst_path.resolve()):
            raise AsmError("실행 중인 어셈블러와 출력 파일 경로가 같음")
        if bin_path.resolve() == lst_path.resolve():
            raise AsmError("바이너리와 리스팅 출력 경로가 같음 (-o에는 .bin 경로 권장)")
        lines = read_source(source)
    except (OSError, UnicodeError, AsmError) as e:
        print(f"입력 오류: {e}", file=sys.stderr)
        return 1

    prog = pass1(lines)
    sec_bytes, rows = None, None
    if not prog.errors:
        layout(prog)
    if not prog.errors:
        sec_bytes, rows = pass2(prog, args.numeric_targets)
    for lineno, msg in prog.warnings:
        where = f"{source}:{lineno}" if lineno else f"{source}"
        print(f"경고 {where}: {msg}", file=sys.stderr)
    if prog.errors:
        remove_failed_outputs(output_paths)
        report_errors(prog, source)
        return 1
    try:
        n = _write_output_files(prog, sec_bytes, rows, bin_path,
                                None if args.no_list else lst_path)
        if args.no_list:
            remove_failed_outputs([lst_path])
    except (OSError, UnicodeError, AsmError) as e:
        remove_failed_outputs(output_paths)
        print(f"출력 오류: {e}", file=sys.stderr)
        return 1
    print(f"text {prog.size['text']}바이트 @ {prog.base['text']:08X}")
    print(f"data {prog.size['data']}바이트 @ {prog.base['data']:08X}")
    print(f"bss  {prog.size['bss']}바이트 @ {prog.base['bss']:08X}")
    outputs = str(bin_path) if args.no_list else f"{bin_path}, {lst_path}"
    print(f"생성: {outputs} (bin {n}바이트)")
    return 0


def assemble_source(source, numeric_targets="relative"):
    prog = pass1(source.splitlines())
    sec_bytes = {"text": bytearray(), "data": bytearray()}
    rows = {"text": [], "data": [], "bss": []}
    if not prog.errors:
        layout(prog)
    if not prog.errors:
        sec_bytes, rows = pass2(prog, numeric_targets)
    return prog, sec_bytes, rows


def make_image(prog, sec_bytes):
    """raw binary = text + 패딩 + data (bss 제외)"""
    if prog.errors:
        raise AsmError("오류가 있는 프로그램은 출력할 수 없음")
    text = bytes(sec_bytes["text"])
    data = bytes(sec_bytes["data"])
    if len(text) != prog.size["text"] or len(data) != prog.size["data"]:
        raise AsmError("영역의 계산된 크기와 생성된 바이트 수가 다름")
    pad = prog.base["data"] - TEXT_START - len(text)
    if pad < 0:
        raise AsmError("text/data 배치가 겹침")
    return text + bytes(pad) + data


def format_listing(prog, sec_bytes, rows):
    text_size = len(sec_bytes["text"])
    pad = prog.base["data"] - TEXT_START - text_size
    pad_rows = []
    for i in range(0, pad, 4):
        n = min(4, pad - i)
        pad_rows.append((TEXT_START + text_size + i, "00" * n, "(패딩)"))
    all_rows = rows["text"] + pad_rows + rows["data"] + rows["bss"]
    lines = [f"{addr:08X} {h:<8} {src}".rstrip() for addr, h, src in all_rows]
    return "\n".join(lines) + "\n\n" + "\n".join(symbol_table(prog)) + "\n"


def _write_output_files(prog, sec_bytes, rows, bin_path, lst_path):
    image = make_image(prog, sec_bytes)
    payloads = [(Path(bin_path), image)]
    if lst_path is not None:
        payloads.append((Path(lst_path), format_listing(prog, sec_bytes, rows).encode("utf-8")))
    temporary = []
    try:
        for target, payload in payloads:
            with tempfile.NamedTemporaryFile(mode="wb", dir=target.parent,
                    prefix="." + target.name + ".", suffix=".tmp", delete=False) as f:
                temp_path = Path(f.name)
                temporary.append((temp_path, target))
                f.write(payload)
        for temp_path, target in temporary:
            os.replace(temp_path, target)
    finally:
        for temp_path, _ in temporary:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
    return len(image)


def remove_failed_outputs(paths):
    for path in paths:
        if path is None:
            continue
        try:
            Path(path).unlink(missing_ok=True)
        except OSError as e:
            print(f"경고: 이전 결과 파일을 지울 수 없음: {path}: {e}", file=sys.stderr)


def run_self_tests():
    import contextlib
    import io

    count = 0

    def check(condition, message):
        nonlocal count
        count += 1
        if not condition:
            raise AssertionError(message)

    def valid(source, mode="relative"):
        prog, data, rows = assemble_source(source, mode)
        check(not prog.errors, f"정상 입력에서 오류: {prog.errors}")
        return prog, data, rows

    def words(source, mode="relative"):
        prog, data, _ = valid(source, mode)
        text = data["text"]
        return [int.from_bytes(text[i:i + 4], "little") for i in range(0, len(text), 4)]

    try:
        golden = [
            ("nop", 0x00000013), ("add t0, a0, a1", 0x00B502B3),
            ("sub t0, a0, a1", 0x40B502B3), ("sw t0, 8(sp)", 0x00512423),
            ("beq a0, a1, +8", 0x00B50463), ("jal ra, +8", 0x008000EF),
            ("j 0", 0x0000006F), ("ret", 0x00008067),
            ("ecall", 0x00000073), ("ebreak", 0x00100073),
            ("fence", 0x0FF0000F), ("mret", 0x30200073), ("wfi", 0x10500073),
        ]
        for source, expected in golden:
            check(words(source) == [expected], f"기계어 불일치: {source}")
        check(words("jal ra, 0x10008", "absolute") == [0x008000EF], "숫자 절대주소 호환")
        check(words(".equ DIST, 8\nbeq a0, a1, DIST") == [0x00B50463], ".equ 거리 처리")
        check(words("beq a0, a1, target\nnop\ntarget: nop")[0] == 0x00B50463,
              "전방 라벨 분기")

        for value in (-2147483648, -2049, -2048, -1, 0, 2047, 2048, 4096,
                      0x12345FFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF):
            machine = words(f"li t0, {value}")
            result = 0
            for inst in machine:
                if inst & 0x7F == 0x37:
                    result = inst & 0xFFFFF000
                elif inst & 0x7F == 0x13:
                    immediate = inst >> 20
                    if immediate & 0x800:
                        immediate -= 0x1000
                    result = (result + immediate) & 0xFFFFFFFF
                else:
                    raise AssertionError("li가 예상하지 않은 명령으로 확장됨")
            check(result == value & 0xFFFFFFFF, f"li 값 복원: {value}")

        p, data, _ = valid(".text\nnop\n.data\n.align 5\nvalue: .word 42\n"
                           ".bss\n.align 6\nbuf: .space 4")
        check(p.symbols["value"] == 0x10020, ".data 절대주소 32바이트 정렬")
        check(p.symbols["buf"] == 0x10040, ".bss 절대주소 64바이트 정렬")
        check(make_image(p, data)[32:36] == b"\x2a\x00\x00\x00", "정렬 후 출력 위치")
        p, data, _ = valid(".text\nstart: nop\n.data\nfirst: .byte 1\n"
                           ".text\nnext: nop\n.data\n.align 2\nsecond: .word start")
        check(p.symbols["next"] == 0x10004 and p.symbols["second"] == 0x10014,
              "영역 재진입과 라벨")
        check(data["data"] == bytes.fromhex("0100000000000100"), ".word 라벨 주소")
        p, data, _ = valid("nop\n.bss\nbuf: .space 1048576")
        check(len(make_image(p, data)) == 16 and p.size["bss"] == 1048576, "bss 파일 제외")
        p, data, _ = valid('.data\n.asciz "count, #done", "quote: \\" ok"\n.byte \'#\', \',\', \'\\\\\'')
        check(data["data"] == b'count, #done\x00quote: " ok\x00#,\\', "문자열/문자 이스케이프")
        check(eval_expr("(1 << 7) | (1 << 18)", {}) == 0x40080, "인터럽트 상수식")
        check(eval_expr("240 * 512 / 4", {}) == 30720, "곱셈/나눗셈 상수식")
        check(eval_expr("-7 / 3", {}) == -2, "정수 나눗셈 0 방향 절사")

        invalid = [
            "j missing", "same: nop\nsame: nop", "addi t0, t0, 2048",
            "addi t0, t0, -2049", "slli t0, t0, 32", "lw x32, 0(sp)",
            "add t0, t1", "add t0,,t1", "add t0, t1, t2,",
            "beq a0, a1, 4096", "jal ra, 1048576", "beq a0, a1, 3",
            "csrrsi t0, mstatus, 32", "csrrw t0, 0x1000, t1",
            ".text extra", ".globl", ".global 123",
            ".equ N, 1\n.equ N, 2", ".equ N, 1 << -1", ".equ N, 1 << 1000000000",
            '.ascii "a"b"', '.asciz "a" "b"', '.asciz "unterminated',
            ".byte 256", ".half -32769", ".word 4294967296",
            ".bss\n.word 0", ".space -1", ".space 67108864",
            ".align -1", ".align 32", ".byte 1\nnop", ".section .text", "fadd.s f0, f1, f2",
        ]
        for source in invalid:
            p, _, _ = assemble_source(source)
            check(bool(p.errors), f"잘못된 입력을 받아들임: {source}")

        p, _, _ = assemble_source(".globl absent\nnop")
        check(not p.errors and any("전역 심볼" in m for _, m in p.warnings), ".globl 미정의는 경고")
        p, _, _ = assemble_source(".bss\nbig: .space 0x40000")
        check(not p.errors and any("스택" in m for _, m in p.warnings), "스택 겹침 경고")
        p, _, _ = assemble_source(".data\n.space 16\n.bss\nsmall: .space 16")
        check(not p.warnings, "정상 크기는 경고 없음")

        # PDF 19쪽 리스팅 기준 (52바이트)
        source = (".equ LEDR, 0xFF200000\n.globl _start\n.text\n"
                  "_start: li sp, _stack_top\nli t0, LEDR\nla t1, count\n"
                  "loop: lw t2, 0(t1)\naddi t2, t2, 1\nsw t2, 0(t1)\n"
                  "sw t2, 0(t0)\nj loop\n.data\ncount: .word 0")
        expected = [0x00040137, 0x00010113, 0xFF2002B7, 0x00028293,
                    0x00000317, 0x02030313, 0x00032383, 0x00138393,
                    0x00732023, 0x0072A023, 0xFF1FF06F, 0, 0]
        p, data, _ = valid(source)
        check(make_image(p, data) == b"".join(w.to_bytes(4, "little") for w in expected),
              "PDF 19쪽 전체 바이너리")

        with tempfile.TemporaryDirectory(prefix="rv32im_selftest_") as directory:
            path = Path(directory) / "sample.s"
            path.write_bytes(b"\xef\xbb\xbf.text\r\nnop\r\n")
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                result = main([str(path)])
            check(result == 0 and path.with_suffix(".bin").exists(), "UTF-8 BOM/CRLF 입력")
            path.write_text("j missing\n", encoding="utf-8")
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                result = main([str(path)])
            check(result == 1 and not path.with_suffix(".bin").exists()
                  and not path.with_suffix(".lst").exists(), "실패 시 이전 산출물 제거")
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                result = main([str(path), "-o", str(path)])
            check(result == 1 and path.read_text() == "j missing\n", "입력 경로 덮어쓰기 방지")
    except Exception as e:
        print(f"자체 검증 실패 ({count}번째 검사): {e}", file=sys.stderr)
        return 1
    print(f"자체 검증 {count}개 통과 (인코딩/정렬/문자열/오류/파일 처리)")
    return 0


def branch_offset(expr, pc, sym, address_symbols=None, numeric_targets="relative"):
    """분기/점프 대상 -> 현재 PC 로부터의 거리

    라벨이 들어간 식은 절대주소로 보고 PC 를 뺀다.
    숫자나 .equ 상수만이면 그 값이 곧 오프셋이다.
    """
    if numeric_targets not in ("relative", "absolute"):
        raise AsmError(f"숫자 분기 대상 해석 방식 오류: {numeric_targets}")
    value = eval_expr(expr, sym)
    names = sym.keys() if address_symbols is None else address_symbols
    has_address = any(m.group(1) in names for m in TOKEN_RE.finditer(expr))
    return value - pc if has_address or numeric_targets == "absolute" else value


if __name__ == "__main__":
    sys.exit(main())
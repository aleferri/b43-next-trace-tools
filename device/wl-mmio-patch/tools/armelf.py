# SPDX-License-Identifier: GPL-2.0
"""What mmioscan.py and wlmmio_patch.py need of a relocatable ARM module:
sections, symbols, relocations and the $a/$d mapping symbols."""
import bisect
import struct
from collections import defaultdict

import capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

RELNAMES = {2: "ABS32", 3: "REL32", 28: "CALL", 29: "JUMP24", 38: "TARGET1",
            40: "V4BX", 42: "PREL31", 43: "MOVW", 44: "MOVT"}


class Sym:
    __slots__ = ("name", "value", "size", "shndx", "type", "bind", "sec")

    def __init__(self, name, value, size, shndx, typ, bind, sec):
        self.name, self.value, self.size = name, value, size
        self.shndx, self.type, self.bind, self.sec = shndx, typ, bind, sec


class Reloc:
    __slots__ = ("off", "type", "sym")

    def __init__(self, off, typ, sym):
        self.off, self.type, self.sym = off, typ, sym

    def tname(self):
        return RELNAMES.get(self.type, str(self.type))


class Module:
    def __init__(self, path):
        self.path = path
        self.fh = open(path, "rb")
        self.elf = ELFFile(self.fh)
        self.secs = {}
        self.secidx = {}
        for i, s in enumerate(self.elf.iter_sections()):
            self.secs[s.name] = s
            self.secidx[i] = s.name
        self._data = {}
        self.symtab = []  # index -> Sym
        for s in self.elf.get_section_by_name(".symtab").iter_symbols():
            shndx = s["st_shndx"]
            sec = self.secidx.get(shndx) if isinstance(shndx, int) else shndx
            self.symtab.append(Sym(s.name, s["st_value"], s["st_size"], shndx,
                                   s["st_info"]["type"], s["st_info"]["bind"], sec))
        # per section: function/object symbols, and the mapping symbols
        self.sec_syms = defaultdict(list)
        self.mapsyms = defaultdict(list)
        for s in self.symtab:
            if not s.name or not isinstance(s.sec, str):
                continue
            if s.name in ("$a", "$d", "$t") or s.name.startswith(("$a.", "$d.", "$t.")):
                self.mapsyms[s.sec].append((s.value, s.name[1]))
            elif s.type in ("STT_FUNC", "STT_OBJECT"):
                self.sec_syms[s.sec].append(s)
        for k in self.sec_syms:
            self.sec_syms[k].sort(key=lambda x: x.value)
        for k in self.mapsyms:
            self.mapsyms[k].sort()
        self._sec_sym_addrs = {k: [s.value for s in v] for k, v in self.sec_syms.items()}
        self.relocs = {}
        for s in self.elf.iter_sections():
            if isinstance(s, RelocationSection):
                self.relocs[self.secidx[s["sh_info"]]] = {
                    r["r_offset"]: Reloc(r["r_offset"], r["r_info_type"],
                                         self.symtab[r["r_info_sym"]])
                    for r in s.iter_relocations()}

    def data(self, sec):
        if sec not in self._data:
            self._data[sec] = self.secs[sec].data()
        return self._data[sec]

    def word(self, sec, off):
        return struct.unpack_from("<I", self.data(sec), off)[0]

    def functions(self, sec=".text"):
        return [s for s in self.sec_syms.get(sec, []) if s.type == "STT_FUNC"]

    def where(self, sec, off):
        """name+off; a trailing '?' marks an offset past the symbol's size
        (code with no symbol of its own, such as a stripped static)."""
        lst = self.sec_syms.get(sec)
        i = bisect.bisect_right(self._sec_sym_addrs[sec], off) - 1 if lst else -1
        if i < 0:
            return f"{sec}+{off:#x}"
        s = lst[i]
        o = off - s.value
        return f"{s.name}+{o:#x}" + ("?" if s.size and o >= s.size else "")

    def is_code(self, sec, off):
        ms = self.mapsyms.get(sec)
        if not ms:
            return True
        i = bisect.bisect_right(ms, (off, "~")) - 1
        return i < 0 or ms[i][1] != "d"


_cs = None


def cs():
    global _cs
    if _cs is None:
        _cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        _cs.detail = True
    return _cs

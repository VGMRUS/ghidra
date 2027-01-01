"""Shim ELF puro de LIEF: fallback del modo estandar PyPy.

Solo se activa bajo PyPy cuando el paquete `lief` no esta
disponible (LIEF no publica ruedas para PyPy); bajo CPython
`mini_ghidra.image` usa LIEF real y este modulo no interviene.

`parse()` cubre ELF (32/64, LE/BE) con la superficie que
mini_ghidra.image usa, incluidos imagebase (min PT_LOAD),
__dt_init/__dt_fini/__dt_init_array/__dt_fini_array sintetizados,
imported/exported de dynsym y libraries desde DT_NEEDED.
Su carga de ICM es byte-identica a la de LIEF real (verificado
en evidencia/pypy, inc.251). Sin soporte PE/Mach-O: para esos
formatos devuelve None y la carga falla como sin LIEF.
"""
import struct
from types import SimpleNamespace as _NS

_MACHINE = {3: "I386", 40: "ARM", 62: "X86_64", 183: "AARCH64", 243: "RISCV"}
_SYMT = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE",
         5: "COMMON", 6: "TLS", 10: "GNU_IFUNC"}


def _cstr(tab, off):
    if off < 0 or off >= len(tab):
        return ""
    end = tab.find(b"\x00", off)
    return tab[off:end if end >= 0 else len(tab)].decode("utf-8", "replace")


def parse(source):
    if isinstance(source, (bytes, bytearray)):
        data = bytes(source)
    else:
        with open(source, "rb") as fh:
            data = fh.read()
    if data[:4] != b"\x7fELF":
        return None
    ei_class, ei_data = data[4], data[5]
    en = "<" if ei_data == 1 else ">"
    is64 = ei_class == 2
    if is64:
        (e_type, e_machine, _ver, e_entry, e_phoff, e_shoff, _flags,
         _ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
         e_shstrndx) = struct.unpack_from(en + "HHIQQQIHHHHHH", data, 16)
        e_flags = struct.unpack_from(en + "I", data, 48)[0]
        shfmt = en + "IIQQQQIIQQ"
        phfmt = en + "IIQQQQQQ"
    else:
        (e_type, e_machine, _ver, e_entry, e_phoff, e_shoff, _flags,
         _ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
         e_shstrndx) = struct.unpack_from(en + "HHIIIIIHHHHHH", data, 16)
        e_flags = struct.unpack_from(en + "I", data, 36)[0]
        shfmt = en + "IIIIIIIIII"
        phfmt = en + "IIIIIIII"
    shsize = struct.calcsize(shfmt)
    raw_secs = []
    for i in range(e_shnum):
        raw_secs.append(struct.unpack_from(
            shfmt, data, e_shoff + i * (e_shentsize or shsize)))

    def sec_bytes(idx):
        vals = raw_secs[idx]
        if vals[1] == 8:  # NOBITS
            return b""
        return data[vals[4]:vals[4] + vals[5]]

    shstr = sec_bytes(e_shstrndx) if 0 <= e_shstrndx < len(raw_secs) else b""
    sections = []
    for vals in raw_secs:
        (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
         sh_link, _info, _align, _entsize) = vals
        # Como LIEF: slice del fichero en offset/size (tambien para
        # NOBITS); si la seccion se sale del EOF, contenido vacio.
        if sh_offset + sh_size <= len(data):
            content = data[sh_offset:sh_offset + sh_size]
        else:
            content = b""
        sections.append(_NS(
            name=_cstr(shstr, sh_name), content=content,
            virtual_address=sh_addr, virtual_size=sh_size, size=sh_size,
            offset=sh_offset, flags=sh_flags, type=sh_type, _link=sh_link,
        ))
    by_name = {s.name: s for s in sections}

    def va_to_off(va):
        for s in sections:
            if s.virtual_address <= va < s.virtual_address + s.size and s.type != 8:
                return s.offset + (va - s.virtual_address)
        return None

    def read32_at_va(va):
        off = va_to_off(va)
        if off is None:
            return 0
        return struct.unpack_from(en + ("Q" if is64 else "I"), data, off)[0]

    # imagebase: minimo PT_LOAD
    imagebase = 0
    loads = []
    phsize = struct.calcsize(phfmt)
    for i in range(e_phnum):
        pv = struct.unpack_from(phfmt, data, e_phoff + i * (e_phentsize or phsize))
        p_type = pv[0]
        # Elf64_Phdr: type,flags,offset,vaddr,...; Elf32_Phdr: type,offset,vaddr,...
        p_vaddr = pv[3] if is64 else pv[2]
        if p_type == 1:
            loads.append(p_vaddr)
    if loads:
        imagebase = min(loads)

    # .dynamic: DT_NEEDED / DT_STRTAB / DT_INIT_ARRAY / DT_FINI_ARRAY
    libraries = []
    imported_functions = []
    exported_symbols = []
    dyn_entries = {}
    dynsec = by_name.get(".dynamic")
    if dynsec is not None:
        esz = 16 if is64 else 8
        fmt = en + ("qQ" if is64 else "iI")
        for off in range(dynsec.offset, dynsec.offset + dynsec.size, esz):
            tag, val = struct.unpack_from(fmt, data, off)
            if tag == 0:
                break
            dyn_entries.setdefault(tag, []).append(val)
    strtab_va = dyn_entries.get(5, [0])[0]
    strtab_off = va_to_off(strtab_va) if strtab_va else None
    strtab = b""
    if strtab_off is not None:
        end = strtab_off
        # acotado por la seccion que contiene el strtab
        for s in sections:
            if s.virtual_address <= strtab_va < s.virtual_address + s.size and s.type != 8:
                end = min(s.offset + s.size, len(data))
                break
        strtab = data[strtab_off:end]
    for need_off in dyn_entries.get(1, []):
        nm = _cstr(strtab, need_off)
        if nm:
            libraries.append(nm)

    # dynsym -> symbols/imported/exported (como lief: symbols incluye
    # definidos e indefinidos; functions sintetiza __dt_*)
    symbols = []
    dynsym_names = []
    for sec in sections:
        if sec.type not in (2, 11):
            continue
        # strtab enlazada por sh_link (indice de seccion)
        link_idx = sec._link
        strtab2 = sec_bytes(link_idx) if 0 <= link_idx < len(raw_secs) else b""
        entsize = (24 if is64 else 16)
        count = sec.size // entsize if entsize else 0
        for j in range(count):
            if is64:
                n_name, n_info, _o, n_shndx, n_value, n_size = struct.unpack_from(
                    en + "IBBHQQ", data, sec.offset + j * entsize)
            else:
                n_name, n_value, n_size, n_info, _o, n_shndx = struct.unpack_from(
                    en + "IIIBBH", data, sec.offset + j * entsize)
            if sec.type == 11:
                dynsym_names.append(_cstr(strtab2, n_name) if n_name else "")
            if not n_name:
                continue
            entry = _NS(name=_cstr(strtab2, n_name), value=n_value,
                        address=n_value, size=n_size,
                        type=_SYMT.get(n_info & 0xF, "NONE"))
            symbols.append(entry)
            bind = n_info >> 4
            stype = n_info & 0xF
            if sec.type == 11:  # DYNSYM: imports de LIEF
                # Indefinido, sin valor, GLOBAL/WEAK y tipo
                # FUNC/GNU_IFUNC (los OBJECT de datos y los WEAK
                # NOTYPE tipo __gmon_start__ quedan fuera, como en
                # LIEF).  Los alias "@VERSION" que LIEF anade en
                # algunos PIE no se sintetizan.
                if (
                    n_shndx == 0
                    and n_value == 0
                    and bind in (1, 2)
                    and stype in (2, 10)
                ):
                    imported_functions.append(entry)
            # Exports como LIEF: combina symtab y dynsym (sin
            # deduplicar entre tablas), definido, GLOBAL/WEAK y
            # tipo FUNC/OBJECT/GNU_IFUNC.  Se excluyen los simbolos
            # de definicion de version en dynsym (ABS OBJECT con
            # valor 0, p.ej. GLIBC_2.31), que LIEF no exporta.
            if (
                n_shndx != 0
                and bind in (1, 2)
                and stype in (1, 2, 10)
                and not (
                    sec.type == 11
                    and n_shndx == 0xFFF1
                    and n_value == 0
                    and stype == 1
                )
            ):
                exported_symbols.append(entry)

    dt_functions = []
    for sec_name, dt_name in ((".init", "__dt_init"), (".fini", "__dt_fini")):
        sec = by_name.get(sec_name)
        if sec is not None and sec.virtual_address:
            dt_functions.append(_NS(name=dt_name, address=sec.virtual_address,
                                    value=sec.virtual_address, size=0))
    for tag, nm in ((26, "__dt_fini_array"), (25, "__dt_init_array")):
        vals = dyn_entries.get(tag)
        if vals and vals[0]:
            target = read32_at_va(vals[0])
            if target:
                dt_functions.append(_NS(name=nm, address=target,
                                        value=target, size=0))
    if ".init_array" in by_name and not any(f.name == "__dt_init_array" for f in dt_functions):
        t = read32_at_va(by_name[".init_array"].virtual_address)
        if t:
            dt_functions.append(_NS(name="__dt_init_array", address=t, value=t, size=0))
    if ".fini_array" in by_name and not any(f.name == "__dt_fini_array" for f in dt_functions):
        t = read32_at_va(by_name[".fini_array"].virtual_address)
        if t:
            dt_functions.append(_NS(name="__dt_fini_array", address=t, value=t, size=0))

    # pltgot_relocations: entradas de .rel.plt/.rela.plt en orden,
    # con el nombre del simbolo dynsym referenciado (como LIEF).
    pltgot_relocations = []
    for sec in sections:
        if sec.name == ".rela.plt":
            entsize, fmt = (24, en + "QQq") if is64 else (12, en + "IIi")
        elif sec.name == ".rel.plt":
            entsize, fmt = (16, en + "QQ") if is64 else (8, en + "II")
        else:
            continue
        for off in range(sec.offset, sec.offset + sec.size, entsize):
            vals = struct.unpack_from(fmt, data, off)
            r_offset, r_info = vals[0], vals[1]
            sym_idx = r_info >> 32 if is64 else r_info >> 8
            sym_name = dynsym_names[sym_idx] if sym_idx < len(dynsym_names) else ""
            pltgot_relocations.append(
                _NS(address=r_offset, symbol=_NS(name=sym_name))
            )

    header = _NS(
        machine_type=_MACHINE.get(e_machine, ""),
        processor_flag=e_flags, file_type=e_type,
        # image._is_big_endian busca el marcador en identity_data
        identity_data="BIG_ENDIAN" if ei_data == 2 else "LITTLE_ENDIAN",
        identity=_NS(osabi=_NS()),
    )
    return _NS(format="ELF", header=header, entrypoint=e_entry,
               imagebase=imagebase, sections=sections, symbols=symbols,
               functions=dt_functions, imported_functions=imported_functions,
               exported_symbols=exported_symbols, libraries=libraries,
               pltgot_relocations=pltgot_relocations)

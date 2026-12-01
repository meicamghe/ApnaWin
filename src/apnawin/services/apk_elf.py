"""Bounded, metadata-only ELF and JNI export inspection for APK libraries."""
from __future__ import annotations

import hashlib
import lzma
import os
import re
import stat
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Any

_MAX_ELF_BYTES = 64 * 1024 * 1024
_MAX_TOTAL_ELF_BYTES = 256 * 1024 * 1024
_MAX_APK_FILE_BYTES = 2 * 1024 * 1024 * 1024
_MAX_ANALYZED_LIBRARIES = 256
_MAX_ZIP_ENTRIES = 100_000
_NATIVE_ABI_COMPONENT = re.compile(r"^[A-Za-z0-9_.+-]{1,64}$")
_NATIVE_LIBRARY_COMPONENT = re.compile(r"^lib[A-Za-z0-9_.+-]{1,120}\.so$")
_MAX_SECTION_HEADERS = 4096
_MAX_PROGRAM_HEADERS = 4096
_MAX_GROUP_WORDS = 65536
_MAX_DYNAMIC_SYMBOL_TABLE_BYTES = 16 * 1024 * 1024
_MAX_DYNAMIC_SYMBOLS = 262144
_MAX_SYMBOLS = 262144
_MACHINE_NAMES = {3: "x86", 40: "arm", 62: "x86_64", 183: "aarch64", 243: "riscv"}

# Expected ELF class and e_machine for Android ABI directory labels.
_ANDROID_ABI_IDENTITY = {
    "armeabi-v7a": (32, 40),
    "arm64-v8a": (64, 183),
    "x86": (32, 3),
    "x86_64": (64, 62),
}


def _abi_compatibility(abi: str, elf: dict[str, Any]) -> dict[str, Any]:
    """Compare ELF header identity with a known Android ABI, not loadability."""
    expected = _ANDROID_ABI_IDENTITY.get(abi)
    if not elf.get("elf_valid"):
        return {"abi_compatible": None, "abi_compatibility_status": "not_checked"}
    if expected is None:
        return {"abi_compatible": None, "abi_compatibility_status": "unknown_abi"}
    expected_class, expected_machine = expected
    matches = (
        elf.get("elf_class") == expected_class
        and elf.get("machine") == expected_machine
        and elf.get("endianness") == "little"
    )
    return {
        "abi_compatible": matches,
        "abi_compatibility_status": "compatible" if matches else "mismatch",
    }


def inspect_elf_bytes(data: bytes) -> dict[str, Any]:
    """Read ELF identity and exported JNI symbol counts; never return symbol names."""
    if len(data) < 16 or data[:4] != b"\x7fELF":
        raise ValueError("native library is not an ELF file")
    elf_class, encoding, ident_version = data[4], data[5], data[6]
    if elf_class not in (1, 2) or encoding not in (1, 2) or ident_version != 1:
        raise ValueError("ELF identification fields are unsupported")
    endian = "<" if encoding == 1 else ">"
    if elf_class == 2:
        header_fmt, section_fmt, symbol_fmt = endian + "16sHHIQQQIHHHHHH", endian + "IIQQQQIIQQ", endian + "IBBHQQ"
        expected_header, expected_section, expected_symbol = 64, 64, 24
    else:
        header_fmt, section_fmt, symbol_fmt = endian + "16sHHIIIIIHHHHHH", endian + "IIIIIIIIII", endian + "IIIBBH"
        expected_header, expected_section, expected_symbol = 52, 40, 16
    if len(data) < expected_header:
        raise ValueError("ELF header is truncated")
    header = struct.unpack_from(header_fmt, data, 0)
    elf_type, machine = header[1], header[2]
    if header[3] != 1:
        raise ValueError("ELF header version is unsupported")
    if header[8] != expected_header:
        raise ValueError("ELF header size is invalid")
    section_offset, section_entry_size, section_count = header[6], header[11], header[12]
    if section_count and section_count > _MAX_SECTION_HEADERS:
        raise ValueError("ELF has too many section headers")
    if section_offset:
        if section_entry_size < expected_section:
            raise ValueError("ELF section header size is invalid")
        if section_offset > len(data) or section_entry_size > len(data) - section_offset:
            raise ValueError("ELF section header table is out of bounds")
        # ELF extended numbering stores the real section count in sh_size
        # of section header zero when e_shnum is zero.
        first_section = struct.unpack_from(section_fmt, data, section_offset)
        if section_count == 0:
            section_count = first_section[5]
            if section_count == 0 or section_count > _MAX_SECTION_HEADERS:
                raise ValueError("ELF extended section count is invalid or exceeds the analysis limit")
        if section_count > _MAX_SECTION_HEADERS:
            raise ValueError("ELF has too many section headers")
        required_table_alignment = 8 if elf_class == 2 else 4
        if section_offset % required_table_alignment:
            raise ValueError("ELF section header table is misaligned")
        if section_count * section_entry_size > len(data) - section_offset:
            raise ValueError("ELF section header table is out of bounds")
        sections = [
            struct.unpack_from(section_fmt, data, section_offset + index * section_entry_size)
            for index in range(section_count)
        ]
        section_name_index = header[13]
        # SHN_XINDEX is reserved for indexes >= 0xFF00. This parser caps
        # section headers at 4096, so such an index cannot be represented.
        if section_name_index == 0xFFFF:
            raise ValueError("ELF extended section-name index exceeds the analysis limit")
        if section_name_index:
            if section_name_index >= len(sections):
                raise ValueError("ELF section-name string-table index is out of bounds")
            name_table = sections[section_name_index]
            if name_table[1] != 3:  # SHT_STRTAB
                raise ValueError("ELF section-name table has an invalid section type")
            name_offset, name_size = name_table[4], name_table[5]
            if name_offset > len(data) or name_size > len(data) - name_offset:
                raise ValueError("ELF section-name string table is out of bounds")
            names = data[name_offset:name_offset + name_size]
            if not names or names[0] != 0:
                raise ValueError("ELF section-name string table is missing its leading NUL")
            for section in sections:
                name_index = section[0]
                if name_index >= len(names) or names.find(b"\x00", name_index) < 0:
                    raise ValueError("ELF section name offset or termination is invalid")
        elif header[13] not in (0, 0xFFFF):
            raise ValueError("ELF section-name string-table index is invalid")
        for section in sections:
            alignment = section[8]
            if alignment > 1 and alignment & (alignment - 1):
                raise ValueError("ELF section alignment is not a power of two")
        # Relocation sections reference a symbol table and, for relocatable
        # objects, the section receiving the relocations. Validate metadata
        # without interpreting architecture-specific relocation records.
        relocation_entry_sizes = (
            {4: 24, 9: 16} if elf_class == 2 else {4: 12, 9: 8}
        )
        for section in sections:
            relocation_type = section[1]
            if relocation_type not in relocation_entry_sizes:
                continue
            relocation_offset, relocation_size = section[4], section[5]
            symbol_index, target_index, entry_size = section[6], section[7], section[9]
            if (
                symbol_index >= len(sections)
                or sections[symbol_index][1] not in (2, 11)
            ):
                raise ValueError("ELF relocation section has an invalid symbol-table reference")
            if target_index >= len(sections):
                raise ValueError("ELF relocation section has an invalid target-section reference")
            # In ET_REL files sh_info identifies the section being relocated;
            # section zero is not a valid relocation target. For ET_EXEC/ET_DYN,
            # zero is permitted for dynamic relocation sections.
            if elf_type == 1 and target_index == 0:
                raise ValueError("ELF relocatable-file relocation target section is missing")
            minimum_entry_size = relocation_entry_sizes[relocation_type]
            if entry_size < minimum_entry_size or relocation_size % entry_size:
                raise ValueError("ELF relocation section entry metadata is invalid")
            if (
                relocation_offset > len(data)
                or relocation_size > len(data) - relocation_offset
            ):
                raise ValueError("ELF relocation section data is out of bounds")
        # SHT_RELR stores class-sized relative-relocation words and is
        # reserved for dynamic-linking objects (ET_EXEC / ET_DYN).
        relr_entry_size = 8 if elf_class == 2 else 4
        for section in sections:
            if section[1] != 19:  # SHT_RELR
                continue
            relr_offset, relr_size, entry_size = section[4], section[5], section[9]
            if elf_type not in (2, 3):  # ET_EXEC / ET_DYN
                raise ValueError("ELF SHT_RELR is only valid in ET_EXEC or ET_DYN files")
            if entry_size != relr_entry_size or relr_size % relr_entry_size:
                raise ValueError("ELF SHT_RELR entry metadata is invalid")
            if relr_offset > len(data) or relr_size > len(data) - relr_offset:
                raise ValueError("ELF SHT_RELR data is out of bounds")
        # Validate section references and bounds for both static and dynamic
        # symbol tables before interpreting any dynamic symbols.
        for section in sections:
            if section[1] not in (2, 11):  # SHT_SYMTAB / SHT_DYNSYM
                continue
            symbol_offset, symbol_size = section[4], section[5]
            string_index, local_boundary, entry_size = section[6], section[7], section[9]
            if section[1] == 11 and symbol_size > _MAX_DYNAMIC_SYMBOL_TABLE_BYTES:
                raise ValueError("ELF dynamic symbol table exceeds the analysis limit")
            if (
                string_index >= len(sections)
                or entry_size < expected_symbol
                or symbol_size % entry_size
            ):
                raise ValueError("ELF symbol table metadata is invalid")
            if symbol_offset > len(data) or symbol_size > len(data) - symbol_offset:
                raise ValueError(
                    "ELF dynamic symbol table is out of bounds"
                    if section[1] == 11 else "ELF symbol table is out of bounds"
                )
            symbol_count = symbol_size // entry_size
            if symbol_count > _MAX_SYMBOLS:
                if section[1] == 11:
                    raise ValueError("ELF dynamic symbol count exceeds the analysis limit")
                raise ValueError("ELF static symbol count exceeds the analysis limit")
            if local_boundary > symbol_count:
                raise ValueError("ELF symbol table local-symbol boundary is invalid")
            string_section = sections[string_index]
            if string_section[1] != 3:  # SHT_STRTAB
                raise ValueError("ELF symbol string table has an invalid section type")
            string_offset, string_size = string_section[4], string_section[5]
            if string_offset > len(data) or string_size > len(data) - string_offset:
                raise ValueError(
                    "ELF dynamic string table is out of bounds"
                    if section[1] == 11 else "ELF symbol string table is out of bounds"
                )
            if not string_size or data[string_offset] != 0:
                raise ValueError(
                    "ELF dynamic string table is missing its leading NUL"
                    if section[1] == 11 else "ELF symbol string table is missing its leading NUL"
                )
        # SHT_SYMTAB_SHNDX provides one 32-bit section index for every
        # symbol-table entry when SHN_XINDEX is used.
        symbol_tables = [
            (index, section)
            for index, section in enumerate(sections)
            if section[1] in (2, 11)  # SHT_SYMTAB / SHT_DYNSYM
        ]
        for symbol_table_index, symbol_table in symbol_tables:
            companion_sections = [
                section for section in sections
                if section[1] == 18 and section[6] == symbol_table_index
            ]
            if len(companion_sections) > 1:
                raise ValueError("ELF symbol table has multiple extended-index sections")
            symbol_offset, symbol_size, symbol_entry_size = (
                symbol_table[4], symbol_table[5], symbol_table[9]
            )
            symbol_count = symbol_size // symbol_entry_size
            # ELF reserves symbol-table entry zero for STN_UNDEF. Its
            # class-specific symbol record must contain only zero fields.
            if symbol_count and any(
                data[symbol_offset:symbol_offset + expected_symbol]
            ):
                raise ValueError("ELF symbol table null entry is not zero")
            companion = companion_sections[0] if companion_sections else None
            if companion is not None:
                companion_offset, companion_size = companion[4], companion[5]
                if companion[7] != 0:
                    raise ValueError("ELF extended symbol-index section sh_info must be zero")
                if companion[9] != 4 or companion_size != symbol_count * 4:
                    raise ValueError("ELF extended symbol-index entry metadata is invalid")
                if (
                    companion_offset > len(data)
                    or companion_size > len(data) - companion_offset
                ):
                    raise ValueError("ELF extended symbol-index data is out of bounds")
            for symbol_index in range(symbol_count):
                symbol_record_offset = symbol_offset + symbol_index * symbol_entry_size
                section_index_offset = symbol_record_offset + (6 if elf_class == 2 else 14)
                symbol_section_index = struct.unpack_from(
                    endian + "H", data, section_index_offset
                )[0]
                extended_section_index = (
                    struct.unpack_from(
                        endian + "I", data, companion[4] + symbol_index * 4
                    )[0]
                    if companion is not None else 0
                )
                if symbol_section_index == 0xFFFF:  # SHN_XINDEX
                    if companion is None:
                        raise ValueError("ELF symbol uses SHN_XINDEX without an extended-index section")
                    if extended_section_index < 0xFF00 or extended_section_index >= len(sections):
                        raise ValueError("ELF extended symbol section index exceeds the analysis limit")
                elif extended_section_index != 0:
                    raise ValueError("ELF unused extended symbol index must be SHN_UNDEF")
        for section_index, section in enumerate(sections):
            if section[1] != 18:  # SHT_SYMTAB_SHNDX
                continue
            linked_index = section[6]
            if linked_index >= len(sections) or sections[linked_index][1] not in (2, 11):
                raise ValueError("ELF extended symbol-index section has an invalid symbol-table reference")
            if section[7] != 0:
                raise ValueError("ELF extended symbol-index section sh_info must be zero")
            if not any(index == linked_index for index, _ in symbol_tables):
                raise ValueError("ELF extended symbol-index section has no associated symbol table")
        # Dynamic sections link to their string tables and contain fixed-size
        # Elf32_Dyn / Elf64_Dyn records. Do not interpret pointer-valued tags:
        # their addresses require program-header mapping and ABI context.
        dynamic_entry_size = 16 if elf_class == 2 else 8
        for section in sections:
            if section[1] != 6:  # SHT_DYNAMIC
                continue
            dynamic_offset, dynamic_size = section[4], section[5]
            string_index, info, entry_size = section[6], section[7], section[9]
            if string_index >= len(sections) or sections[string_index][1] != 3:
                raise ValueError("ELF dynamic section has an invalid string-table reference")
            if info != 0:
                raise ValueError("ELF dynamic section sh_info must be zero")
            if entry_size != dynamic_entry_size or dynamic_size % dynamic_entry_size:
                raise ValueError("ELF dynamic section entry metadata is invalid")
            if dynamic_offset > len(data) or dynamic_size > len(data) - dynamic_offset:
                raise ValueError("ELF dynamic section data is out of bounds")
            # DT_NULL terminates the dynamic array and must be its final entry.
            # Read only d_tag; d_un may contain an ABI-specific pointer or value.
            if dynamic_size < dynamic_entry_size:
                raise ValueError("ELF dynamic section is missing its DT_NULL terminator")
            tag_format = endian + ("q" if elf_class == 2 else "i")
            final_tag = struct.unpack_from(tag_format, data, dynamic_offset + dynamic_size - dynamic_entry_size)[0]
            if final_tag != 0:
                raise ValueError("ELF dynamic section is missing its DT_NULL terminator")
        # The SysV SHT_HASH layout is class-independent: two 32-bit counts,
        # followed by nbucket bucket words and nchain chain words. Both arrays
        # contain indexes into the linked symbol table.
        for section in sections:
            if section[1] != 5:  # SHT_HASH
                continue
            hash_offset, hash_size = section[4], section[5]
            symbol_index, info, alignment, entry_size = section[6], section[7], section[8], section[9]
            if (
                symbol_index >= len(sections)
                or sections[symbol_index][1] not in (2, 11)
            ):
                raise ValueError("ELF hash section has an invalid symbol-table reference")
            if info != 0:
                raise ValueError("ELF hash section sh_info must be zero")
            if entry_size != 4 or hash_size < 8 or hash_size % 4:
                raise ValueError("ELF hash section entry metadata is invalid")
            if hash_offset > len(data) or hash_size > len(data) - hash_offset:
                raise ValueError("ELF hash section data is out of bounds")
            bucket_count, chain_count = struct.unpack_from(endian + "II", data, hash_offset)
            symbol_table = sections[symbol_index]
            symbol_entry_size = symbol_table[9]
            symbol_count = symbol_table[5] // symbol_entry_size
            required_size = 8 + 4 * (bucket_count + chain_count)
            if (
                bucket_count == 0
                or chain_count != symbol_count
                or required_size != hash_size
            ):
                raise ValueError("ELF hash section table dimensions are invalid")
            word_count = (required_size - 8) // 4
            for word_index in range(word_count):
                value = struct.unpack_from(
                    endian + "I", data, hash_offset + 8 + word_index * 4
                )[0]
                if value >= chain_count:
                    raise ValueError("ELF hash section contains an invalid symbol index")
        # SHT_GNU_HASH uses four 32-bit header words, class-sized Bloom
        # words, then 32-bit buckets and chains. Chain words are hashes, not
        # symbol indexes; their low bit marks the end of a bucket chain.
        gnu_bloom_word_size = 8 if elf_class == 2 else 4
        for section in sections:
            if section[1] != 0x6FFFFFF6:  # SHT_GNU_HASH
                continue
            hash_offset, hash_size = section[4], section[5]
            symbol_index, info, alignment, entry_size = section[6], section[7], section[8], section[9]
            if (
                symbol_index >= len(sections)
                or sections[symbol_index][1] != 11  # SHT_DYNSYM
            ):
                raise ValueError("ELF GNU hash section has an invalid dynamic-symbol-table reference")
            if info != 0:
                raise ValueError("ELF GNU hash section sh_info must be zero")
            expected_entry_size = 4 if elf_class == 1 else 0
            if (
                entry_size != expected_entry_size
                or alignment != gnu_bloom_word_size
                or hash_size < 16
            ):
                raise ValueError("ELF GNU hash section entry metadata is invalid")
            if hash_offset > len(data) or hash_size > len(data) - hash_offset:
                raise ValueError("ELF GNU hash section data is out of bounds")
            bucket_count, symbol_offset, bloom_count, bloom_shift = struct.unpack_from(
                endian + "IIII", data, hash_offset
            )
            symbol_table = sections[symbol_index]
            symbol_count = symbol_table[5] // symbol_table[9]
            if (
                bucket_count == 0
                or bloom_count == 0
                or bloom_count & (bloom_count - 1)
                or symbol_offset > symbol_count
            ):
                raise ValueError("ELF GNU hash section table dimensions are invalid")
            bloom_bytes = bloom_count * gnu_bloom_word_size
            bucket_bytes = bucket_count * 4
            chain_count = symbol_count - symbol_offset
            chain_bytes = chain_count * 4
            required_size = 16 + bloom_bytes + bucket_bytes + chain_bytes
            if required_size != hash_size:
                raise ValueError("ELF GNU hash section table dimensions are invalid")
            bucket_offset = hash_offset + 16 + bloom_bytes
            chain_offset = bucket_offset + bucket_bytes
            # Every non-empty bucket must start at a represented dynamic
            # symbol, and its forward chain must reach a low-bit terminator.
            # Cache visited chain words so malformed overlapping buckets
            # cannot cause repeated quadratic scans.
            visited_chains = bytearray(chain_count)
            for bucket_index in range(bucket_count):
                first_symbol = struct.unpack_from(
                    endian + "I", data, bucket_offset + bucket_index * 4
                )[0]
                if first_symbol == 0:
                    continue
                if first_symbol < symbol_offset or first_symbol >= symbol_count:
                    raise ValueError("ELF GNU hash section contains an invalid bucket symbol index")
                chain_index = first_symbol - symbol_offset
                while chain_index < chain_count and not visited_chains[chain_index]:
                    visited_chains[chain_index] = 1
                    chain_hash = struct.unpack_from(
                        endian + "I", data, chain_offset + chain_index * 4
                    )[0]
                    if chain_hash & 1:
                        break
                    chain_index += 1
                else:
                    raise ValueError("ELF GNU hash section contains an unterminated chain")
        # SHT_GROUP is valid only in relocatable objects. A section may
        # belong to at most one group, and its group header precedes it.
        grouped_members = set()
        for group_index, section in enumerate(sections):
            if section[1] != 17:  # SHT_GROUP
                continue
            if elf_type != 1:  # ET_REL
                raise ValueError("ELF section group is only valid in ET_REL files")
            if section[2] != 0:
                raise ValueError("ELF section group header flags must be zero")
            group_offset, group_size = section[4], section[5]
            symbol_table_index, signature_index, entry_size = section[6], section[7], section[9]
            if (
                symbol_table_index >= len(sections)
                or sections[symbol_table_index][1] not in (2, 11)
            ):
                raise ValueError("ELF section group has an invalid symbol-table reference")
            symbol_table = sections[symbol_table_index]
            symbol_entry_size = symbol_table[9]
            if symbol_entry_size < expected_symbol or symbol_table[5] % symbol_entry_size:
                raise ValueError("ELF section group references an invalid symbol table")
            symbol_count = symbol_table[5] // symbol_entry_size
            if signature_index == 0 or signature_index >= symbol_count:
                raise ValueError("ELF section group signature symbol index is invalid")
            if entry_size != 4 or group_size < 8 or group_size % 4:
                raise ValueError("ELF section group entry metadata is invalid")
            if group_size // 4 > _MAX_GROUP_WORDS:
                raise ValueError("ELF section group exceeds the analysis limit")
            if group_offset > len(data) or group_size > len(data) - group_offset:
                raise ValueError("ELF section group data is out of bounds")
            group_words = struct.unpack_from(
                endian + "I" * (group_size // 4), data, group_offset
            )
            # GRP_MASKOS and GRP_MASKPROC are reserved for ABI-specific use.
            allowed_group_flags = 0x1 | 0x0FF00000 | 0xF0000000
            if group_words[0] & ~allowed_group_flags:
                raise ValueError("ELF section group flags are invalid")
            members = group_words[1:]
            if (
                any(member <= group_index or member >= len(sections) for member in members)
                or len(set(members)) != len(members)
                or any(member in grouped_members for member in members)
            ):
                raise ValueError("ELF section group member index is invalid")
            # Every listed member must carry SHF_GROUP and cannot be shared
            # with a second SHT_GROUP section.
            if any(not (sections[member][2] & 0x200) for member in members):
                raise ValueError("ELF section group member is missing SHF_GROUP")
            grouped_members.update(members)
        # SHF_GROUP is meaningful only for ET_REL and every flagged section
        # must be accounted for by exactly one group above.
        for member_index, member_section in enumerate(sections):
            if member_section[2] & 0x200:
                if elf_type != 1:
                    raise ValueError("ELF SHF_GROUP is only valid in ET_REL files")
                if member_index not in grouped_members:
                    raise ValueError("ELF SHF_GROUP section is not referenced by a group")
        # File-backed sections must remain within the input. SHT_NOBITS
        # occupies memory but has no bytes in the ELF file; section zero can
        # carry extended-numbering metadata in sh_size.
        for index, section in enumerate(sections):
            if index == 0 or section[1] == 8:  # SHT_NULL / SHT_NOBITS
                continue
            section_data_offset, section_data_size = section[4], section[5]
            if (
                section_data_offset > len(data)
                or section_data_size > len(data) - section_data_offset
            ):
                raise ValueError("ELF section data is out of bounds")
    else:
        if section_count:
            raise ValueError("ELF section table offset is missing")
        if header[13] != 0:
            raise ValueError("ELF section-name index requires a section table")
        sections = []
    # Validate the program-header table envelope without interpreting
    # segment types, virtual addresses, or file-to-memory mappings.
    program_offset, program_entry_size, program_count = header[5], header[9], header[10]
    expected_program_entry = 56 if elf_class == 2 else 32
    if program_count == 0xFFFF:  # PN_XNUM: actual count is sh_info in section zero.
        if not sections:
            raise ValueError("ELF extended program-header count requires section zero")
        program_count = sections[0][7]
        if program_count == 0:
            raise ValueError("ELF extended program-header count is invalid")
    if program_count > _MAX_PROGRAM_HEADERS:
        raise ValueError("ELF has too many program headers")
    if program_count:
        if not program_offset:
            raise ValueError("ELF program-header table offset is missing")
        if program_entry_size < expected_program_entry:
            raise ValueError("ELF program-header entry size is invalid")
        required_program_alignment = 8 if elf_class == 2 else 4
        if program_offset % required_program_alignment:
            raise ValueError("ELF program-header table is misaligned")
        if (
            program_offset > len(data)
            or program_count * program_entry_size > len(data) - program_offset
        ):
            raise ValueError("ELF program-header table is out of bounds")
    elif program_offset:
        raise ValueError("ELF program-header table offset exists without entries")
    interpreter_path = None
    for index in range(program_count):
        record_offset = program_offset + index * program_entry_size
        if elf_class == 2:
            p_type, _flags, p_offset, _vaddr, _paddr, p_filesz, _p_memsz, _align = (
                struct.unpack_from(endian + "IIQQQQQQ", data, record_offset)
            )
        else:
            p_type, p_offset, _vaddr, _paddr, p_filesz, _p_memsz, _flags, _align = (
                struct.unpack_from(endian + "IIIIIIII", data, record_offset)
            )
        if p_type != 3:  # PT_INTERP
            continue
        if interpreter_path is not None:
            raise ValueError("ELF contains multiple PT_INTERP segments")
        if (
            p_filesz < 2
            or p_filesz > 4096
            or p_offset > len(data)
            or p_filesz > len(data) - p_offset
        ):
            raise ValueError("ELF PT_INTERP segment is invalid or out of bounds")
        interpreter_bytes = data[p_offset:p_offset + p_filesz]
        if interpreter_bytes[-1] != 0 or b"\\x00" in interpreter_bytes[:-1]:
            raise ValueError("ELF PT_INTERP path is not a single NUL-terminated string")
        try:
            interpreter_path = interpreter_bytes[:-1].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("ELF PT_INTERP path is not valid UTF-8") from exc
        if not interpreter_path.startswith("/"):
            raise ValueError("ELF PT_INTERP path is not absolute")
    interpreter_present = interpreter_path is not None
    if elf_type == 2:  # ET_EXEC
        execution_model = "executable"
    elif elf_type == 3 and interpreter_present:  # ET_DYN with PT_INTERP
        execution_model = "pie_executable_candidate"
    elif elf_type == 3:
        execution_model = "shared_object_candidate"
    elif elf_type == 1:  # ET_REL
        execution_model = "relocatable_object"
    else:
        execution_model = "unknown"
    dynamic_symbols = 0
    jni_symbols = 0
    jni_onload = False
    dynsym_found = False
    for section in sections:
        if section[1] != 11:
            continue
        dynsym_found = True
        symbol_offset, symbol_size, string_index, entry_size = section[4], section[5], section[6], section[9]
        if string_index >= len(sections) or entry_size < expected_symbol:
            raise ValueError("ELF dynamic symbol metadata is invalid")
        if symbol_size > _MAX_DYNAMIC_SYMBOL_TABLE_BYTES:
            raise ValueError("ELF dynamic symbol table exceeds the analysis limit")
        if symbol_offset > len(data) or symbol_size > len(data) - symbol_offset:
            raise ValueError("ELF dynamic symbol table is out of bounds")
        if symbol_size % entry_size:
            raise ValueError("ELF dynamic symbol table has an invalid size")
        string_section = sections[string_index]
        if string_section[1] != 3:  # SHT_STRTAB
            raise ValueError("ELF dynamic symbol string table has an invalid section type")
        string_offset, string_size = string_section[4], string_section[5]
        if string_offset > len(data) or string_size > len(data) - string_offset:
            raise ValueError("ELF dynamic string table is out of bounds")
        strings = data[string_offset:string_offset + string_size]
        # ELF string-table index zero is the empty string. A dynamic symbol
        # table must reference a non-empty string table with that NUL byte.
        if not strings or strings[0] != 0:
            raise ValueError("ELF dynamic string table is missing its leading NUL")
        count = symbol_size // entry_size
        if count > _MAX_DYNAMIC_SYMBOLS:
            raise ValueError("ELF dynamic symbol count exceeds the analysis limit")
        if section[7] > count:
            raise ValueError("ELF dynamic symbol local-symbol boundary is invalid")
        dynamic_symbols += count
        # Validate every name offset in bounded O(n log n + string-table)
        # time. Calling bytes.find independently for attacker-chosen offsets
        # can otherwise repeatedly scan the same large suffix.
        name_offsets = []
        for index in range(count):
            symbol = struct.unpack_from(
                symbol_fmt, data, symbol_offset + index * entry_size
            )
            name_offset = symbol[0]
            if name_offset >= len(strings):
                raise ValueError("ELF symbol name offset is invalid")
            name_offsets.append(name_offset)
        name_offsets.sort()
        name_ends = {}
        terminator = -1
        previous_offset = -1
        for name_offset in name_offsets:
            if name_offset == previous_offset:
                continue
            if name_offset > terminator:
                terminator = strings.find(b"\x00", name_offset)
                if terminator < 0:
                    raise ValueError("ELF symbol name is not terminated")
            name_ends[name_offset] = terminator
            previous_offset = name_offset
        # sh_info is the index of the first non-local dynamic symbol. Check
        # binding order only after symbol-name validation so malformed names
        # retain their specific diagnostics.
        symbol_info_offset = 4 if elf_class == 2 else 12
        for symbol_index in range(count):
            record_offset = symbol_offset + symbol_index * entry_size
            symbol_info = data[record_offset + symbol_info_offset]
            is_local = (symbol_info >> 4) == 0  # STB_LOCAL
            if (symbol_index < section[7]) != is_local:
                raise ValueError("ELF symbol table local-symbol ordering is invalid")
        for index in range(count):
            symbol = struct.unpack_from(
                symbol_fmt, data, symbol_offset + index * entry_size
            )
            if elf_class == 2:
                name_offset, info, other, section_index = symbol[:4]
            else:
                name_offset, _value, _size, info, other, section_index = symbol
            binding, symbol_type, visibility = info >> 4, info & 0x0F, other & 0x3
            if not section_index or binding not in (1, 2) or visibility not in (0, 3):
                continue
            # JNI entry points are functions; a data object with a Java_-like
            # name is not a callable JNI export.
            if symbol_type != 2:  # STT_FUNC
                continue
            name = strings[name_offset:name_ends[name_offset]]
            if name == b"JNI_OnLoad":
                jni_onload = True
            elif name.startswith(b"Java_"):
                jni_symbols += 1
    # Static symbol tables do not contribute to JNI export counts, but their
    # sh_info boundary is still structural ELF metadata and must be enforced.
    # Dynamic tables were checked above, after validating their symbol names.
    symbol_info_offset = 4 if elf_class == 2 else 12
    for section in sections:
        if section[1] != 2:  # SHT_SYMTAB (SHT_DYNSYM checked above)
            continue
        symbol_offset, symbol_size, entry_size = section[4], section[5], section[9]
        count = symbol_size // entry_size
        for symbol_index in range(count):
            record_offset = symbol_offset + symbol_index * entry_size
            symbol_info = data[record_offset + symbol_info_offset]
            is_local = (symbol_info >> 4) == 0  # STB_LOCAL
            if (symbol_index < section[7]) != is_local:
                raise ValueError("ELF symbol table local-symbol ordering is invalid")
    return {
        "elf_valid": True,
        "elf_class": 64 if elf_class == 2 else 32,
        "endianness": "little" if encoding == 1 else "big",
        "machine": machine,
        "machine_name": _MACHINE_NAMES.get(machine, "unknown"),
        "file_type": elf_type,
        "execution_model": execution_model,
        "interpreter_present": interpreter_present,
        "interpreter_path": interpreter_path,
        "program_header_count": program_count,
        "dynamic_symbol_table_present": dynsym_found,
        "dynamic_symbol_count": dynamic_symbols if dynsym_found else None,
        "jni_exported_symbol_count": jni_symbols if dynsym_found else None,
        "jni_onload_exported": jni_onload if dynsym_found else None,
        "inspection_status": "complete" if dynsym_found else "no_dynamic_symbol_table",
    }


def inspect_apk_native_libraries(apk_path: str | Path, libraries: list[dict[str, Any]]) -> dict[str, Any]:
    """Inspect bounded .so bytes in memory; do not write or execute archive members."""
    results = []
    total_bytes = 0
    skipped = 0
    path = Path(apk_path)
    try:
        if path.is_symlink():
            raise ValueError("APK symbolic links are not accepted")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(path, flags)
        stream = os.fdopen(descriptor, "rb")
    except OSError as exc:
        raise ValueError("APK path must refer to an existing regular file") from exc
    with stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("APK path must refer to an existing regular file")
        if before.st_size > _MAX_APK_FILE_BYTES:
            raise ValueError("APK file exceeds the native inspection size limit")
        try:
            archive = zipfile.ZipFile(stream)
        except (OSError, zipfile.BadZipFile) as exc:
            raise ValueError("APK is not a readable ZIP archive") from exc
        with archive:
            archive_entries = archive.infolist()
            if len(archive_entries) > _MAX_ZIP_ENTRIES:
                raise ValueError("APK contains too many ZIP entries for native inspection")
            member_names = [entry.filename for entry in archive_entries]
            if len(member_names) != len(set(member_names)):
                raise ValueError("APK contains duplicate ZIP entry names")
            members_by_name = {entry.filename: entry for entry in archive_entries}
            for item in libraries:
                if len(results) >= _MAX_ANALYZED_LIBRARIES:
                    skipped += 1
                    continue
                if not isinstance(item, dict):
                    raise ValueError("native library inventory row is invalid")
                abi = item.get("abi")
                library_name = item.get("library_name")
                if (
                    not isinstance(abi, str) or not _NATIVE_ABI_COMPONENT.fullmatch(abi)
                    or abi in {".", ".."}
                    or not isinstance(library_name, str)
                    or not _NATIVE_LIBRARY_COMPONENT.fullmatch(library_name)
                ):
                    raise ValueError("native library inventory row contains an unsafe member name")
                name = f"lib/{abi}/{library_name}"
                size = item.get("file_size_bytes")
                base = {
                    "abi": abi,
                    "library_name": library_name,
                    "apk_member": name,
                }
                if type(size) is not int or size < 0 or size > _MAX_ELF_BYTES:
                    results.append({**base, "inspection_status": "skipped_size_limit", "abi_compatible": None, "abi_compatibility_status": "not_checked"})
                    skipped += 1
                    continue
                member_info = members_by_name.get(name)
                if (
                    member_info is None
                    or member_info.is_dir()
                    or (
                        stat.S_IFMT(member_info.external_attr >> 16) not in (0, stat.S_IFREG)
                    )
                    or member_info.file_size != size
                ):
                    results.append({**base, "inspection_status": "invalid_or_unreadable", "abi_compatible": None, "abi_compatibility_status": "not_checked"})
                    skipped += 1
                    continue
                if total_bytes + size > _MAX_TOTAL_ELF_BYTES:
                    results.append({**base, "inspection_status": "skipped_total_size_limit", "abi_compatible": None, "abi_compatibility_status": "not_checked"})
                    skipped += 1
                    continue
                try:
                    with archive.open(member_info, "r") as member:
                        data = member.read(_MAX_ELF_BYTES + 1)
                    # Account for every byte read, including malformed ELF members.
                    # Otherwise repeated parser failures could bypass the aggregate
                    # I/O budget because the counter advanced only after parsing.
                    total_bytes += len(data)
                    if len(data) > _MAX_ELF_BYTES or len(data) != size:
                        raise ValueError("native library size does not match bounded metadata")
                    member_sha256 = hashlib.sha256(data).hexdigest()
                    parsed = inspect_elf_bytes(data)
                    results.append({
                        **base,
                        "file_size_bytes": len(data),
                        "member_sha256": member_sha256,
                        **parsed,
                        **_abi_compatibility(item["abi"], parsed),
                    })
                except (KeyError, OSError, RuntimeError, ValueError, zipfile.BadZipFile, EOFError, zlib.error, lzma.LZMAError):
                    results.append({**base, "inspection_status": "invalid_or_unreadable", "abi_compatible": None, "abi_compatibility_status": "not_checked"})
                    skipped += 1
        after = os.fstat(stream.fileno())
        snapshot_before = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
        snapshot_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        if snapshot_before != snapshot_after:
            raise ValueError("APK file changed while native libraries were being inspected")
    return {
        "libraries": results,
        "libraries_inspected": sum(item.get("inspection_status") in ("complete", "no_dynamic_symbol_table") for item in results),
        "abi_compatibility_counts": {
            status: sum(item.get("abi_compatibility_status") == status for item in results)
            for status in ("compatible", "mismatch", "unknown_abi", "not_checked")
        },
        "abi_mismatch_count": sum(item.get("abi_compatibility_status") == "mismatch" for item in results),
        "jni_exported_library_count": sum((item.get("jni_exported_symbol_count") or 0) > 0 for item in results),
        "jni_onload_library_count": sum(item.get("jni_onload_exported") is True for item in results),
        "skipped_library_count": skipped,
        "bytes_read_in_memory": total_bytes,
        "archive_members_written": False,
        "native_code_executed": False,
        "raw_symbol_names_included": False,
    }

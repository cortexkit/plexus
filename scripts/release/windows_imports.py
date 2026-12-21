"""Check Windows release ZIP members for Visual C++ runtime DLL imports."""

# PE reader and CRT matching from Automations (CortexKit/basal, commit 40f7f5b0, script/release/assets.py).
import re
import struct
from zipfile import ZipFile


VC_RUNTIME_PREFIXES = ("vcruntime", "msvcp", "concrt", "vcomp", "vccorlib")


def pe_imports(image):
    """Yield the DLL names from the regular and delay-load PE import tables."""
    if image[:2] != b"MZ":
        raise ValueError("missing PE DOS signature")
    pe, = struct.unpack_from("<I", image, 0x3C)
    if pe < 0x40 or image[pe:pe + 4] != b"PE\0\0":
        raise ValueError("missing PE signature")

    section_count, = struct.unpack_from("<H", image, pe + 6)
    optional_size, = struct.unpack_from("<H", image, pe + 20)
    optional = pe + 24
    section_table = optional + optional_size
    if section_table + section_count * 40 > len(image):
        raise ValueError("truncated PE headers")
    magic, = struct.unpack_from("<H", image, optional)
    if magic == 0x10B:  # PE32
        directories_offset, base_offset, base_type = 96, 28, "<I"
    elif magic == 0x20B:  # PE32+
        directories_offset, base_offset, base_type = 112, 24, "<Q"
    else:
        raise ValueError(f"unsupported PE optional header magic {magic:#x}")
    if optional_size < directories_offset:
        raise ValueError("truncated PE optional header")
    image_base, = struct.unpack_from(base_type, image, optional + base_offset)
    headers_size, = struct.unpack_from("<I", image, optional + 60)
    directories = optional + directories_offset
    directory_count, = struct.unpack_from("<I", image, directories - 4)
    if directories + directory_count * 8 > section_table:
        raise ValueError("truncated PE data directories")

    # Resolve RVAs only to file-backed data. The end bounds each string or
    # descriptor table so an unterminated read cannot spill into adjacent data.
    ranges = [(0, headers_size, 0)]
    for section in range(section_table, section_table + section_count * 40, 40):
        rva, raw_size, raw_offset = struct.unpack_from("<III", image, section + 12)
        ranges.append((rva, raw_size, raw_offset))

    def file_range(rva):
        for start_rva, size, offset in ranges:
            if start_rva <= rva < start_rva + size:
                start = offset + rva - start_rva
                end = min(offset + size, len(image))
                if start < end:
                    return start, end
        raise ValueError(f"PE RVA {rva:#x} is not backed by file data")

    for index, words, name_field in ((1, 5, 3), (13, 8, 1)):
        if index >= directory_count:
            continue
        rva, size = struct.unpack_from("<II", image, directories + index * 8)
        if not (rva or size):
            continue
        if not rva or not size:
            raise ValueError(f"incomplete PE import directory {index}")
        start, end = file_range(rva)
        if start + size > end:
            raise ValueError(f"truncated PE import directory {index}")
        descriptor = struct.Struct(f"<{words}I")
        for offset in range(start, start + size - descriptor.size + 1, descriptor.size):
            fields = descriptor.unpack_from(image, offset)
            if not any(fields):
                break
            name_rva = fields[name_field]
            if index == 13:
                # Legacy delay descriptors record a virtual address, not an RVA.
                if fields[0] == 0:
                    name_rva -= image_base
                elif fields[0] != 1:
                    raise ValueError(f"unsupported PE delay-import attributes {fields[0]:#x}")
            if name_rva <= 0:
                raise ValueError(f"missing DLL name in PE import directory {index}")
            name, limit = file_range(name_rva)
            terminator = image.find(b"\0", name, limit)
            if terminator <= name:
                raise ValueError(f"invalid DLL name in PE import directory {index}")
            yield image[name:terminator].decode("ascii")
        else:
            raise ValueError(f"unterminated PE import directory {index}")


def verify_windows_crt(image, label):
    try:
        imports = list(pe_imports(image))
    except (ValueError, struct.error) as error:
        raise ValueError(f"{label}: invalid PE: {error}") from error
    blocked = []
    for dll in imports:
        name = dll.lower().removesuffix(".dll")
        # Versioned msvcr DLLs are redistributables; the system msvcrt.dll is not.
        if name.startswith(VC_RUNTIME_PREFIXES) or re.fullmatch(r"msvcr[0-9]+d?|ucrtbased", name):
            if dll not in blocked:
                blocked.append(dll)
    if blocked:
        raise ValueError(f"{label}: imports Visual C++ runtime DLL(s): {', '.join(blocked)}")
    print(f"{label}: PE imports: {', '.join(imports) or '(none)'}")


def verify_windows_archive(path):
    with ZipFile(path) as archive:
        images = [member for member in archive.infolist() if member.filename.lower().endswith((".exe", ".dll"))]
        if not images:
            raise ValueError(f"{path}: no Windows executables or DLLs in ZIP")
        for member in images:
            verify_windows_crt(archive.read(member), f"{path}: {member.filename}")

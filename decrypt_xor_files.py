#!/usr/bin/env python3
from __future__ import annotations

import argparse
from pathlib import Path
import struct
import zlib


MAGIC_SIGNATURES = {
    ".png": bytes.fromhex("89504E470D0A1A0A"),
    ".wmv": bytes.fromhex("3026B2758E66CF11A6D900AA0062CE6C"),
    ".asf": bytes.fromhex("3026B2758E66CF11A6D900AA0062CE6C"),
    ".psb": b"PSB\x00",
}

ASF_OBJECT_GUIDS = [
    bytes.fromhex("A1DCAB8C47A9CF118EE400C00C205365"),
    bytes.fromhex("B503BF5F2EA9CF118EE300C00C205365"),
    bytes.fromhex("5FBF03B52EA9CF118EE300C00C205365"),
    bytes.fromhex("40A4D0D207E3D21197F000A0C95EA850"),
    bytes.fromhex("DC29E2D6DA35D111903400A0C90349BE"),
    bytes.fromhex("4052D1861D31D011A3A400A0C90348F6"),
    bytes.fromhex("9107DCB7B7A9CF118EE600C00C205365"),
    bytes.fromhex("CE75F87B8D46D1118D82006097C9A2B2"),
    bytes.fromhex("3626B2758E66CF11A6D900AA0062CE6C"),
]


def infer_xor_key(path: Path) -> int:
    signature = MAGIC_SIGNATURES.get(path.suffix.lower())
    if signature is None:
        known = ", ".join(sorted(MAGIC_SIGNATURES))
        raise ValueError(f"{path}: unknown extension; known extensions: {known}")

    with path.open("rb") as f:
        head = f.read(len(signature))

    if len(head) < len(signature):
        raise ValueError(f"{path}: file is shorter than expected signature")

    key = head[0] ^ signature[0]
    decoded = bytes(byte ^ key for byte in head)
    if decoded != signature:
        raise ValueError(
            f"{path}: no single-byte XOR key matches the expected {path.suffix} signature"
        )

    return key


def xor_decrypt_file(src: Path, dst: Path, key: int, chunk_size: int = 1024 * 1024) -> None:
    with src.open("rb") as fin, dst.open("wb") as fout:
        while True:
            chunk = fin.read(chunk_size)
            if not chunk:
                break
            fout.write(bytes(byte ^ key for byte in chunk))


def default_output_path(path: Path) -> Path:
    return path.with_name(f"{path.stem}.dec{path.suffix}")


def crc32_png_chunk(chunk_type: bytes, chunk_data: bytes) -> bytes:
    return struct.pack(">I", zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF)


def decrypt_png_with_split_xor(src: Path, dst: Path) -> tuple[int, int]:
    enc = src.read_bytes()
    if len(enc) < 45:
        raise ValueError(f"{src}: too small for PNG")

    key_meta = enc[0] ^ 0x89
    dec_meta = bytes(byte ^ key_meta for byte in enc)
    if dec_meta[:8] != MAGIC_SIGNATURES[".png"]:
        raise ValueError(f"{src}: PNG signature key inference failed")

    off = 8
    idat_off = -1
    idat_len = -1
    while off + 8 <= len(enc):
        length = struct.unpack(">I", dec_meta[off : off + 4])[0]
        chunk_type = dec_meta[off + 4 : off + 8]
        end = off + 12 + length
        if chunk_type == b"IDAT" and end <= len(enc):
            idat_off = off
            idat_len = length
            break
        if end > len(enc) or not all(65 <= c <= 122 for c in chunk_type):
            idat_off = off
            idat_len = len(enc) - idat_off - 24
            break
        off = end

    if idat_off < 0 or idat_len < 0:
        raise ValueError(f"{src}: could not locate IDAT using metadata key")

    expected_idat_header = struct.pack(">I", idat_len) + b"IDAT"
    key_image = enc[idat_off] ^ expected_idat_header[0]
    if bytes(enc[idat_off + i] ^ key_image for i in range(8)) != expected_idat_header:
        raise ValueError(f"{src}: IDAT key inference failed")

    out = bytearray(dec_meta[:idat_off])

    # Recompute CRCs for metadata chunks. Some extracted files keep encrypted
    # or otherwise stale CRC bytes even when the chunk payload is otherwise OK.
    pos = 8
    while pos < idat_off:
        length = struct.unpack(">I", out[pos : pos + 4])[0]
        chunk_type = bytes(out[pos + 4 : pos + 8])
        data_start = pos + 8
        data_end = data_start + length
        out[data_end : data_end + 4] = crc32_png_chunk(
            chunk_type, bytes(out[data_start:data_end])
        )
        pos = data_end + 4

    out.extend(byte ^ key_image for byte in enc[idat_off:])

    # Repair zlib Adler-32 and PNG CRC for every IDAT chunk.
    pos = idat_off
    while pos + 8 <= len(out):
        length = struct.unpack(">I", out[pos : pos + 4])[0]
        chunk_type = bytes(out[pos + 4 : pos + 8])
        data_start = pos + 8
        data_end = data_start + length
        crc_end = data_end + 4
        if crc_end > len(out):
            raise ValueError(f"{src}: truncated PNG chunk at 0x{pos:X}")
        if chunk_type == b"IDAT":
            stream = bytes(out[data_start:data_end])
            if len(stream) >= 6:
                raw = zlib.decompress(stream[2:-4], -15)
                out[data_end - 4 : data_end] = struct.pack(">I", zlib.adler32(raw) & 0xFFFFFFFF)
        out[data_end:crc_end] = crc32_png_chunk(chunk_type, bytes(out[data_start:data_end]))
        pos = crc_end
        if chunk_type == b"IEND":
            break

    dst.write_bytes(out)
    return key_meta, key_image


def infer_asf_split_keys(src: Path) -> tuple[int, int, int]:
    with src.open("rb") as f:
        head = f.read(8192)

    asf_header = MAGIC_SIGNATURES[".wmv"]
    key_header = head[0] ^ asf_header[0]
    if bytes(byte ^ key_header for byte in head[:16]) != asf_header:
        raise ValueError(f"{src}: ASF signature key inference failed")

    pos = 30
    while pos + 24 <= len(head):
        decoded = bytes(byte ^ key_header for byte in head[pos : pos + 24])
        size = struct.unpack("<Q", decoded[16:24])[0]
        if decoded[:16] in ASF_OBJECT_GUIDS and 24 <= size <= src.stat().st_size:
            pos += size
            continue

        for guid in ASF_OBJECT_GUIDS:
            key_body = head[pos] ^ guid[0]
            if bytes(head[pos + i] ^ key_body for i in range(16)) == guid:
                return key_header, key_body, pos
        raise ValueError(f"{src}: could not infer ASF split key at 0x{pos:X}")

    raise ValueError(f"{src}: ASF split point was not found in initial header")


def decrypt_wmv_with_split_xor(src: Path, dst: Path) -> tuple[int, int, int]:
    key_header, key_body, split_at = infer_asf_split_keys(src)
    with src.open("rb") as fin, dst.open("wb") as fout:
        pos = 0
        while True:
            chunk = fin.read(1024 * 1024)
            if not chunk:
                break
            out = bytearray(chunk)
            for i, byte in enumerate(out):
                out[i] = byte ^ (key_header if pos + i < split_at else key_body)
            fout.write(out)
            pos += len(chunk)
    return key_header, key_body, split_at


def decrypt_scn_psb(src: Path, dst: Path) -> tuple[int, bool]:
    with src.open("rb") as f:
        head = f.read(16)
    if len(head) < 16:
        raise ValueError(f"{src}: too small for PSB/SCN")

    key = head[1] ^ ord("S")
    if head[2] ^ key != ord("B") or head[3] ^ key != 0:
        raise ValueError(f"{src}: could not infer PSB/SCN XOR key")

    patched_magic = False
    with src.open("rb") as fin, dst.open("wb") as fout:
        first = True
        while True:
            chunk = fin.read(1024 * 1024)
            if not chunk:
                break
            out = bytearray(byte ^ key for byte in chunk)
            if first:
                if bytes(out[:4]) != b"PSB\x00":
                    out[:4] = b"PSB\x00"
                    patched_magic = True
                first = False
            fout.write(out)

    return key, patched_magic


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Decrypt files encrypted with a constant single-byte XOR key."
    )
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        help="Directory for decrypted files. Defaults to each input file's directory.",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Overwrite output files if they already exist.",
    )
    parser.add_argument(
        "--png-split",
        action="store_true",
        help="Repair PNG files that use separate XOR keys for metadata and image chunks.",
    )
    parser.add_argument(
        "--wmv-split",
        action="store_true",
        help="Decrypt ASF/WMV files that switch XOR key after initial header objects.",
    )
    parser.add_argument(
        "--split",
        action="store_true",
        help="Use split-key handling for supported formats.",
    )
    args = parser.parse_args()

    if args.output_dir is not None:
        args.output_dir.mkdir(parents=True, exist_ok=True)

    for src in args.files:
        if not src.is_file():
            raise FileNotFoundError(src)

        dst = (
            args.output_dir / default_output_path(src).name
            if args.output_dir is not None
            else default_output_path(src)
        )
        if dst.exists() and not args.overwrite:
            raise FileExistsError(f"{dst} already exists; pass --overwrite to replace it")

        suffix = src.suffix.lower()
        if (args.png_split or args.split) and suffix == ".png":
            key_meta, key_image = decrypt_png_with_split_xor(src, dst)
            print(
                f"{src} -> {dst}  meta_key=0x{key_meta:02X} image_key=0x{key_image:02X}"
            )
        elif (args.wmv_split or args.split) and suffix in {".wmv", ".asf"}:
            key_header, key_body, split_at = decrypt_wmv_with_split_xor(src, dst)
            print(
                f"{src} -> {dst}  header_key=0x{key_header:02X} body_key=0x{key_body:02X} split=0x{split_at:X}"
            )
        elif suffix == ".scn":
            key, patched_magic = decrypt_scn_psb(src, dst)
            patch_note = " patched_magic" if patched_magic else ""
            print(f"{src} -> {dst}  key=0x{key:02X}{patch_note}")
        else:
            key = infer_xor_key(src)
            xor_decrypt_file(src, dst, key)
            print(f"{src} -> {dst}  key=0x{key:02X}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

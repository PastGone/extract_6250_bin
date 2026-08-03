#!/usr/bin/env python3
"""
GFH 子分区提取工具
==================
解析 MT6250 固件中 GFH (General File Header) 头部链，
提取嵌套子分区 (Bootloader, MAUI 内核)。

GFH 头部链结构:
  FILE_INFO (MMM\x01, 56 bytes) → 描述该分区的元信息
  ├─ 嵌套 GFH (MMM\x01, MMM\x02, MMM\x03, MMM\x05) → 子分区
  └─ 实际数据 (ARM 向量表 / 代码 / 资源)

Bootloader 区 (0x800 ~ 0x2980, 8 KB):
  ├─ 0x800  FILE_INFO    (56 B)  → 分区元信息
  ├─ 0x838  GFH_INFO     (0x70064 B) → 设备信息
  ├─ 0x898  GFH          (0x1000C B) → 闪存布局
  ├─ 0x8C0  EMI_INFO     (0x101C8 B) → 外部存储器接口
  └─ 0x98C  ARM 向量表   (8544 B)  → 实际 Bootloader 代码

MAUI 内核区 (0x8000 ~ 0xE2A0, 25 KB):
  ├─ 0x8000  FILE_INFO    (56 B)  → 分区元信息
  ├─ 0x8038  GFH          (0x1000C B) → 内核信息
  └─ 0x8060  ARM 向量表   (25216 B) → 实际内核代码

用法:
    python3 gfh_sub_partition.py <firmware.bin>
    python3 gfh_sub_partition.py <firmware.bin> --all
"""

import struct
import os
import sys
import argparse
from typing import List, Dict, Optional


GFH_MAGICS = {
    b'\x4D\x4D\x4D\x01': 'FILE_INFO',
    b'\x4D\x4D\x4D\x02': 'GFH_INFO',
    b'\x4D\x4D\x4D\x03': 'GFH_EXT',
    b'\x4D\x4D\x4D\x05': 'EMI_INFO',
}

# 已知分区入口
PARTITION_ENTRIES = {
    'bootloader': {
        'gfh_offset': 0x00000800,
        'data_offset': 0x0000098C,
        'data_size': 8544,
        'desc': 'Bootloader (ARM 向量表 + 初始化代码)',
    },
    'maui_kernel': {
        'gfh_offset': 0x00008000,
        'data_offset': 0x00008060,
        'data_size': 25216,
        'desc': 'MAUI / Nucleus PLUS RTOS 内核',
    },
    'rom_fs': {
        'gfh_offset': 0x00020000,
        'data_offset': 0x00020300,
        'data_size': 8736432,
        'desc': 'ROM 文件系统',
    },
    'extra': {
        'gfh_offset': 0x008752B0,
        'data_offset': 0x008752E8,
        'data_size': 5650248,
        'desc': 'Extra Section',
    },
}


def parse_gfh_chain(data: bytes, start_offset: int) -> List[dict]:
    """
    解析 GFH 头部链。
    返回 GFH 头部列表, 每个包含 type, offset, size, fields。
    """
    chain = []
    pos = start_offset

    while pos < len(data) - 4:
        magic = data[pos:pos + 4]

        if magic[:3] != b'MMM':
            # 不是 GFH, 链结束
            break

        gfh_type = GFH_MAGICS.get(magic, f'UNKNOWN(0x{magic[3]:02X})')
        entry = {
            'type': gfh_type,
            'offset': pos,
            'magic': magic.hex(),
        }

        if magic == b'\x4D\x4D\x4D\x01':  # FILE_INFO
            # Standard 56-byte header
            if pos + 56 > len(data):
                break
            entry['size'] = 56
            # Read partition size from offset 0x20
            entry['part_size'] = struct.unpack_from('<I', data, pos + 0x20)[0]
            # Read identifier (offset 8-20)
            identifier = data[pos + 8:pos + 20].rstrip(b'\x00')
            entry['identifier'] = identifier.decode('ascii', errors='replace')
            entry['field_24'] = struct.unpack_from('<I', data, pos + 0x18)[0]
            entry['field_28'] = struct.unpack_from('<I', data, pos + 0x1C)[0]
            chain.append(entry)
            pos += 56
            continue

        elif magic == b'\x4D\x4D\x4D\x03':  # GFH_EXT
            if pos + 8 > len(data):
                break
            size = struct.unpack_from('<I', data, pos + 4)[0]
            entry['size'] = size
            entry['field_8'] = struct.unpack_from('<I', data, pos + 8)[0]
            entry['field_12'] = struct.unpack_from('<I', data, pos + 12)[0]
            chain.append(entry)
            pos += size
            continue

        elif magic == b'\x4D\x4D\x4D\x05':  # EMI_INFO
            if pos + 8 > len(data):
                break
            size = struct.unpack_from('<I', data, pos + 4)[0]
            entry['size'] = size
            entry['ext_marker'] = data[pos + 8:pos + 12].hex()
            chain.append(entry)
            pos += size
            continue

        elif magic == b'\x4D\x4D\x4D\x02':
            if pos + 8 > len(data):
                break
            size = struct.unpack_from('<I', data, pos + 4)[0]
            entry['size'] = size
            chain.append(entry)
            pos += size
            continue

        else:
            # Unknown GFH type
            entry['size'] = 56  # assume 56
            chain.append(entry)
            pos += 56
            break

    return chain


def extract_gfh_sub_parts(data: bytes, part_name: str,
                          output_dir: str) -> List[dict]:
    """
    提取指定分区的 GFH 子结构。
    返回提取的文件列表。
    """
    info = PARTITION_ENTRIES.get(part_name)
    if not info:
        return []

    chain = parse_gfh_chain(data, info['gfh_offset'])
    extracted = []

    # 提取 GFH 头部链
    for i, gfh in enumerate(chain):
        gfh_data = data[gfh['offset']:gfh['offset'] + gfh['size']]
        fname = f"{part_name}_gfh_{i:02d}_{gfh['type']}.bin"
        out_path = os.path.join(output_dir, fname)
        with open(out_path, 'wb') as f:
            f.write(gfh_data)
        extracted.append({
            'filename': fname,
            'size': gfh['size'],
            'type': gfh['type'],
            'desc': f"GFH 头部 #{i} ({gfh['type']})",
        })

    # 提取实际数据
    data_start = info['data_offset']
    data_size = info['data_size']
    data_content = data[data_start:data_start + data_size]
    fname = f"{part_name}_code.bin"
    out_path = os.path.join(output_dir, fname)
    with open(out_path, 'wb') as f:
        f.write(data_content)
    extracted.append({
        'filename': fname,
        'size': len(data_content),
        'type': 'CODE',
        'desc': info['desc'],
    })

    return extracted


def print_gfh_chain(data: bytes, part_name: str, start_offset: int):
    """打印 GFH 头部链的详细信息。"""
    chain = parse_gfh_chain(data, start_offset)
    print(f"\n  [{part_name}] GFH 头部链 ({len(chain)} 个头部):")
    print(f"  {'偏移':>10s}  {'类型':<20s}  {'大小':>10s}  {'详情'}")
    print(f"  {'-'*10}  {'-'*20}  {'-'*10}  {'-'*40}")

    for gfh in chain:
        detail = ""
        if 'identifier' in gfh:
            detail = f"id='{gfh['identifier']}'"
        if 'part_size' in gfh:
            detail += f", part_size={gfh['part_size']:,}"
        if 'field_8' in gfh:
            detail += f", field_8={gfh['field_8']}"
        if 'field_12' in gfh:
            detail += f", field_12={gfh['field_12']}"
        if 'ext_marker' in gfh:
            detail += f", ext={gfh['ext_marker']}"

        size_str = f"{gfh['size']:,}" if isinstance(gfh.get('size'), int) else "?"
        print(f"  0x{gfh['offset']:08X}  {gfh['type']:<20s}  {size_str:>10s}  "
              f"{detail}")

    # 打印数据区
    info = PARTITION_ENTRIES.get(part_name)
    if info:
        data_start = info['data_offset']
        data_size = info['data_size']
        print(f"\n  实际数据: 0x{data_start:08X} ~ 0x{data_start + data_size:08X} "
              f"({data_size:,} bytes)")
        # 检查数据区前面是否有空隙
        last_gfh_end = max(g['offset'] + g.get('size', 0) for g in chain) \
            if chain else start_offset
        if data_start > last_gfh_end:
            gap = data_start - last_gfh_end
            print(f"  头部链尾部间隙: {gap} bytes (0x{gap:X})")


def main():
    parser = argparse.ArgumentParser(
        description="MT6250 GFH 子分区提取工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
    python3 gfh_sub_partition.py firmware.bin
    python3 gfh_sub_partition.py firmware.bin --all
    python3 gfh_sub_partition.py firmware.bin -o ./sub_parts
        """,
    )
    parser.add_argument("input", help="固件 .bin 文件")
    parser.add_argument("-o", "--output", default="./gfh_sub_parts",
                        help="输出目录 (默认: ./gfh_sub_parts)")
    parser.add_argument("--all", action="store_true",
                        help="提取所有分区 (默认只提取 bootloader + MAUI)")
    parser.add_argument("--info", action="store_true",
                        help="仅显示 GFH 链信息, 不提取")
    args = parser.parse_args()

    with open(args.input, 'rb') as f:
        data = f.read()

    print(f"输入文件: {args.input}")
    print(f"文件大小: {len(data):,} bytes ({len(data)/1024/1024:.2f} MB)")
    print(f"\nGFH 分区子结构分析:")
    print(f"{'='*70}")

    # 分析 bootloader
    print_gfh_chain(data, 'bootloader', 0x800)

    # 分析 MAUI
    print_gfh_chain(data, 'maui_kernel', 0x8000)

    if args.all:
        print_gfh_chain(data, 'rom_fs', 0x20000)
        print_gfh_chain(data, 'extra', 0x8752B0)

    if args.info:
        return

    # 提取
    print(f"\n提取子分区到: {args.output}")
    print(f"{'-'*40}")

    parts_to_extract = ['bootloader', 'maui_kernel']
    if args.all:
        parts_to_extract.extend(['rom_fs', 'extra'])

    total = 0
    for part in parts_to_extract:
        os.makedirs(os.path.join(args.output, part), exist_ok=True)
        extracted = extract_gfh_sub_parts(data, part,
                                          os.path.join(args.output, part))
        for e in extracted:
            print(f"  ✓ {part}/{e['filename']:<35s} {e['size']:>10,} bytes  "
                  f"{e['desc']}")
            total += 1

    print(f"\n✓ 提取完成, 共 {total} 个文件")


if __name__ == '__main__':
    main()
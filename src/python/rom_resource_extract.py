#!/usr/bin/env python3
"""
ROM 文件系统资源提取工具
========================
从 MT6250 固件的 ROM 文件系统分区中提取所有嵌入资源文件。

ROM 文件系统结构:
  - 8.33 MB 连续数据块
  - 开头是 ARM 向量表 (32 bytes)
  - 接着是偏移表 / 初始化代码
  - 资源按类型顺序排列 (BMP, WAV, MIDI, PNG, JPG, GIF, JAR)
  - 资源之间无目录结构, 通过魔数签名识别边界

提取的资源类型:
  - BMP (位图)      ~210 个
  - GIF (动画)      ~241 个
  - JPG (照片)      ~105 个
  - PNG (图标)      ~36 个
  - WAV (音频)      ~18 个
  - MIDI (铃声)     ~7 个
  - JAR (Java 应用) ~45 个 (含 Zip 文件)

用法:
    python3 rom_extract.py <rom_filesystem.bin> [--output <dir>]
    python3 rom_extract.py <firmware.bin> --rom-offset 0x20038
"""

import struct
import os
import sys
import argparse
import hashlib
from typing import List, Tuple, Optional


# 资源类型魔数定义
MAGIC_PATTERNS = {
    'bmp': {
        'magic': b'BM',
        'ext': '.bmp',
        'desc': 'Windows Bitmap',
        'min_size': 54,  # BMP header minimum
    },
    'gif': {
        'magic': b'GIF8',
        'ext': '.gif',
        'desc': 'GIF 动画',
        'min_size': 13,
    },
    'jpg': {
        'magic': b'\xff\xd8\xff',
        'ext': '.jpg',
        'desc': 'JPEG 图片',
        'min_size': 100,
    },
    'png': {
        'magic': b'\x89PNG',
        'ext': '.png',
        'desc': 'PNG 图标',
        'min_size': 67,
    },
    'wav': {
        'magic': b'RIFF',
        'ext': '.wav',
        'desc': 'WAV 音频',
        'min_size': 44,
        'validator': lambda d, off: (
            off + 12 <= len(d) and d[off + 8:off + 12] == b'WAVE'
        ),
    },
    'midi': {
        'magic': b'MThd',
        'ext': '.mid',
        'desc': 'MIDI 铃声',
        'min_size': 14,
    },
    'jar': {
        'magic': b'PK\x03\x04',
        'ext': '.jar',
        'desc': 'Java 应用 (JAR/ZIP)',
        'min_size': 30,
    },
    'amr': {
        'magic': b'#!AMR',
        'ext': '.amr',
        'desc': 'AMR 音频',
        'min_size': 6,
    },
    'mp3': {
        'magic': b'\xff\xfb',
        'ext': '.mp3',
        'desc': 'MP3 音频',
        'min_size': 100,
    },
    'imelody': {
        'magic': b'BEGIN:IMELODY',
        'ext': '.imy',
        'desc': 'iMelody 铃声',
        'min_size': 20,
    },
}


def find_all_resources(data: bytes) -> List[dict]:
    """
    扫描数据, 找到所有资源文件的起始位置和类型。
    返回按偏移排序的资源列表。
    """
    # 收集所有候选位置
    candidates = []

    for res_type, info in MAGIC_PATTERNS.items():
        magic = info['magic']
        pos = 0
        while True:
            idx = data.find(magic, pos)
            if idx == -1:
                break
            # 验证器
            if 'validator' in info and not info['validator'](data, idx):
                pos = idx + 1
                continue
            candidates.append({
                'offset': idx,
                'type': res_type,
                'ext': info['ext'],
                'desc': info['desc'],
            })
            pos = idx + 1

    # 按偏移排序
    candidates.sort(key=lambda x: x['offset'])

    # 去重: 同一偏移只保留一个 (取最先匹配的)
    seen = set()
    resources = []
    for c in candidates:
        if c['offset'] not in seen:
            seen.add(c['offset'])
            resources.append(c)

    return resources


def estimate_resource_size(data: bytes, offset: int, res_type: str,
                           next_offset: Optional[int] = None) -> int:
    """
    估算资源文件的大小。
    策略:
    1. 如果是 JAR/ZIP: 读取 ZIP 中央目录获取精确大小
    2. 如果是 BMP: 读取 BMP 头部获取精确大小
    3. 如果是 WAV: 读取 RIFF 头部获取精确大小
    4. 如果是 GIF: 搜索 GIF 结束标记
    5. 其他: 使用下一个资源位置作为边界
    """
    if offset >= len(data):
        return 0

    if res_type == 'jar':
        # ZIP 文件: 从中央目录记录获取精确大小
        # 搜索 EOCD (End of Central Directory): PK\x05\x06
        eocd = data.rfind(b'PK\x05\x06', offset, min(offset + 10 * 1024 * 1024, len(data)))
        if eocd != -1 and eocd + 22 <= len(data):
            # EOCD offset 12: central directory size (4 bytes)
            # EOCD offset 16: central directory offset (4 bytes)
            cd_size = struct.unpack_from('<I', data, eocd + 12)[0]
            cd_offset = struct.unpack_from('<I', data, eocd + 16)[0]
            eocd_size = 22 + struct.unpack_from('<H', data, eocd + 20)[0]
            return (cd_offset + cd_size + eocd_size) - offset

    elif res_type == 'bmp':
        if offset + 6 <= len(data):
            bmp_size = struct.unpack_from('<I', data, offset + 2)[0]
            return bmp_size

    elif res_type == 'wav':
        if offset + 8 <= len(data):
            riff_size = struct.unpack_from('<I', data, offset + 4)[0] + 8
            return riff_size

    elif res_type == 'gif':
        # GIF 结束标记: 0x3B
        end = data.find(b'\x00\x3B', offset + 10)
        if end != -1:
            return end + 2 - offset

    elif res_type == 'png':
        # PNG 结束标记: IEND chunk
        end = data.find(b'IEND\xae\x42\x60\x82', offset + 8)
        if end != -1:
            return end + 12 - offset

    # 回退: 使用下一个资源偏移
    if next_offset is not None and next_offset > offset:
        return next_offset - offset

    # 最后回退: 使用魔数类型的最小大小
    info = MAGIC_PATTERNS.get(res_type)
    if info:
        return min(len(data) - offset, info['min_size'])

    return 0


def extract_resources(data: bytes, output_dir: str) -> List[dict]:
    """提取所有资源文件到输出目录。"""
    resources = find_all_resources(data)
    print(f"发现 {len(resources)} 个资源候选")

    os.makedirs(output_dir, exist_ok=True)

    # 按类型创建子目录
    type_dirs = {}
    for info in MAGIC_PATTERNS:
        d = os.path.join(output_dir, info['ext'].lstrip('.'))
        os.makedirs(d, exist_ok=True)
        type_dirs[info['ext']] = d

    extracted = []
    skipped = 0
    type_counts = {}

    for i, res in enumerate(resources):
        # 下一个资源位置
        next_off = None
        for j in range(i + 1, len(resources)):
            # 确保下一个资源有足够的魔数间距
            if resources[j]['offset'] > res['offset'] + 10:  # 至少 10 bytes 间距
                next_off = resources[j]['offset']
                break

        size = estimate_resource_size(data, res['offset'], res['type'], next_off)

        # 合理性检查
        if size < MAGIC_PATTERNS[res['type']]['min_size']:
            skipped += 1
            continue

        if res['offset'] + size > len(data):
            size = len(data) - res['offset']

        if size > 50 * 1024 * 1024:  # 拒绝超过 50MB 的单文件
            skipped += 1
            continue

        # 提取
        ext = res['ext']
        count = type_counts.get(ext, 0)
        fname = f"{res['type']}_{count:04d}{ext}"
        out_path = os.path.join(type_dirs[ext], fname)

        file_data = data[res['offset']:res['offset'] + size]
        with open(out_path, 'wb') as f:
            f.write(file_data)

        type_counts[ext] = count + 1
        extracted.append({
            **res,
            'filename': fname,
            'size': size,
            'path': out_path,
        })

    print(f"\n提取结果:")
    print(f"  成功: {len(extracted)} 个文件")
    print(f"  跳过: {skipped} 个 (太小/太大)")
    print(f"\n按类型统计:")
    for ext, count in sorted(type_counts.items()):
        desc = MAGIC_PATTERNS.get(ext.lstrip('.'), {}).get('desc', '?')
        total_size = sum(r['size'] for r in extracted if r['ext'] == ext)
        print(f"  {ext:<6s} ({desc:<25s}): {count:>4d} 个, "
              f"{total_size/1024:>8.0f} KB")

    return extracted


def verify_extraction(extracted: List[dict]) -> bool:
    """验证提取的文件完整性。"""
    print(f"\n验证提取文件...")
    all_ok = True
    for res in extracted:
        if not os.path.exists(res['path']):
            print(f"  ✗ {res['filename']}: 文件不存在")
            all_ok = False
            continue
        actual = os.path.getsize(res['path'])
        if actual != res['size']:
            print(f"  ✗ {res['filename']}: 大小 {actual} ≠ {res['size']}")
            all_ok = False
            continue

    if all_ok:
        print(f"  ✓ 全部 {len(extracted)} 个文件验证通过")
    return all_ok


def main():
    parser = argparse.ArgumentParser(
        description="MT6250 ROM 文件系统资源提取工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
    python3 rom_extract.py rom_filesystem.bin
    python3 rom_extract.py rom_filesystem.bin -o ./resources
    python3 rom_extract.py firmware.bin --rom-offset 0x20038
        """,
    )
    parser.add_argument("input", help="ROM 文件系统分区 (03_rom_filesystem.bin)")
    parser.add_argument("-o", "--output", default="./rom_resources",
                        help="输出目录 (默认: ./rom_resources)")
    parser.add_argument("--rom-offset", default=None,
                        help="ROM 文件系统在固件中的偏移")
    parser.add_argument("--scan-only", action="store_true",
                        help="仅扫描, 不提取")
    args = parser.parse_args()

    with open(args.input, 'rb') as f:
        data = f.read()

    print(f"输入文件: {args.input}")
    print(f"文件大小: {len(data):,} bytes ({len(data)/1024/1024:.2f} MB)")

    # 如果指定了偏移, 截取
    if args.rom_offset:
        offset = int(args.rom_offset, 16) if args.rom_offset.startswith('0x') \
            else int(args.rom_offset)
        data = data[offset:]
        print(f"ROM 偏移:  0x{offset:08X}")

    if args.scan_only:
        resources = find_all_resources(data)
        print(f"\n发现 {len(resources)} 个资源候选")
        for res in resources[:30]:
            print(f"  0x{res['offset']:08X}  {res['type']:<6s}  {res['desc']}")
        if len(resources) > 30:
            print(f"  ... 还有 {len(resources) - 30} 个")
        return

    extracted = extract_resources(data, args.output)
    verify_extraction(extracted)

    print(f"\n✓ 提取完成! 文件保存在: {args.output}")


if __name__ == '__main__':
    main()
#!/usr/bin/env python3
"""
MT6250 固件分割工具 (Python)
=============================
适用于 AHONG50_11B_MT6250 系列功能手机固件 (MediaTek MT6250 SoC)。
解析 GFH (General File Header) 分区表，提取各分区并做一致性校验。

用法:
    python3 mtk6250_split.py <firmware.bin> [--output <dir>] [--verify]

输出文件:
    01_bootloader.bin      - Bootloader (ARM 向量表 + 初始化代码)
    02_maui_kernel.bin     - MAUI/Nucleus RTOS 内核
    03_rom_filesystem.bin  - ROM 文件系统 (图片/音频/字体/JAR)
    04_extra_section.bin   - 扩展段 (LZMA + ALICE 压缩代码)
    05_fat12_system.img    - FAT12 系统盘 (NVRAM/Java 配置)
    06_fat12_user.img      - FAT12 用户盘

固件布局 (16 MB):
  ┌────────────────────────────────────────────────────┐
  │ 0x00000000  SF_BOOT 头部 (2 KB)                      │
  │ 0x00000800  Bootloader (8 KB 区域, 代码 8544 B)      │
  │ 0x00002980  [空隙 0xFF]                             │
  │ 0x00008000  MAUI 内核 (25 KB 区域, 代码 25216 B)      │
  │ 0x0000E2A0  [空隙 0xFF]                             │
  │ 0x00020000  ROM 文件系统 (8.33 MB)                    │
  │ 0x00874EB0  [空隙 0xFF]                             │
  │ 0x008752B0  Extra Section (5.39 MB)                  │
  │ 0x00DD89F8  [空隙 0xFF]                             │
  │ 0x00EABC00  FAT12 System Drive (1.38 MB)             │
  │ 0x00ECAE00  FAT12 User Drive (100 KB)               │
  │ 0x00EE3E00  [空隙 0xFF]                             │
  │ 0x01000000  固件末尾                                 │
  └────────────────────────────────────────────────────┘
"""

import struct
import hashlib
import os
import sys
import argparse
from typing import List, Optional, Tuple, Dict


# ============================================================
# GFH 分区定义
# ============================================================
# 每个条目: (名称, GFH偏移, 数据起始偏移, 数据大小, 输出文件名)
# 数据起始偏移 = GFH偏移 + GFH头部链长度
# 数据大小 = GFH偏移0x20处的size字段 - 对齐值
GFH_PARTITIONS = [
    {
        "name": "bootloader",
        "gfh_offset": 0x00000800,
        "data_offset": 0x0000098C,   # GFH链: 0x800→0x98C (396 bytes)
        "data_size": 8544,            # GFH field 0x20: 8576, minus 32 align
        "filename": "01_bootloader.bin",
        "desc": "Bootloader (ARM 向量表 + 初始化代码)",
    },
    {
        "name": "maui_kernel",
        "gfh_offset": 0x00008000,
        "data_offset": 0x00008060,   # GFH链: 0x8000→0x8060 (96 bytes)
        "data_size": 25216,           # GFH field 0x20: 25248, minus 32 align
        "filename": "02_maui_kernel.bin",
        "desc": "MAUI / Nucleus PLUS RTOS 内核",
    },
    {
        "name": "rom_filesystem",
        "gfh_offset": 0x00020000,
        "data_offset": 0x00020300,   # GFH链: 0x20000→0x20300 (768 bytes)
        "data_size": 8736432,         # GFH field 0x20: 8736432
        "filename": "03_rom_filesystem.bin",
        "desc": "ROM 文件系统 (图片/音频/字体/JAR)",
    },
    {
        "name": "extra_section",
        "gfh_offset": 0x008752B0,
        "data_offset": 0x008752E8,   # GFH链: 0x8752B0→0x8752E8 (56 bytes)
        "data_size": 5650248,         # GFH field 0x20: 5650248
        "filename": "04_extra_section.bin",
        "desc": "扩展段 (LZMA段 + ALICE 压缩代码)",
    },
]

# 已知 SHA256 校验值 (用于一致性验证)
KNOWN_HASHES: Dict[str, str] = {
    "01_bootloader.bin":
        "d67e87c8764a192c469e9eef35e636c4e45c15b849a66b6b5ffeffe81b63d155",
    "02_maui_kernel.bin":
        "e1ba08f469b1b0c40be7a12a3297898f61f7fc1f53175a1d2db43adb52bd81f5",
    "03_rom_filesystem.bin":
        "6bdb8b2dc9d2cfd1c8efcfbb0cefc67e0faa0ed59d2ba37a9d52c74e4d6f6125",
    "04_extra_section.bin":
        "f69bc0c7f1869106df3b5e3ecf49d4fb7bc852d574748a4ce71d9ad2f42587e8",
}

# 固件整体 SHA256 (用于快速验证)
KNOWN_FIRMWARE_HASH = (
    "a3e3cb561b5fa82cfe55e28a7b7c43b90ff1dd07f7c9d2e1f881c32968e4bd31"
)

GFH_MAGIC_FILE_INFO = b"\x4D\x4D\x4D\x01"


def read_file(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def write_file(path: str, data: bytes):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_fat12_partitions(data: bytes) -> List[dict]:
    """扫描固件中的 FAT12 分区 (OEM 名称 'FileSys ')。"""
    partitions = []
    pos = 0
    while pos < len(data) - 512:
        if data[pos] == 0xEB and data[pos + 2] == 0x90:
            oem = data[pos + 3:pos + 11].decode("ascii", errors="replace").strip()
            if oem == "FileSys":
                sector_size = struct.unpack_from("<H", data, pos + 11)[0]
                cluster_size = data[pos + 13]
                total_sectors = struct.unpack_from("<H", data, pos + 19)[0]
                if sector_size == 512 and 0 < total_sectors < 100000:
                    partitions.append({
                        "offset": pos,
                        "size": total_sectors * sector_size,
                        "sectors": total_sectors,
                        "sector_size": sector_size,
                        "cluster_size": cluster_size,
                        "oem": oem,
                    })
        pos += 1

    # 命名
    for i, p in enumerate(partitions):
        kind = "system" if i == 0 else "user"
        p["name"] = f"fat12_{kind}"
        p["filename"] = f"0{i + 5}_fat12_{kind}.img"
        p["desc"] = f"FAT12 {'系统盘' if i == 0 else '用户盘'} (NVRAM/Java配置)" if i == 0 else "FAT12 用户盘"

    return partitions


def verify_gfh(data: bytes, gfh_offset: int) -> bool:
    """验证 GFH 头部魔数。"""
    if gfh_offset + 4 > len(data):
        return False
    return data[gfh_offset:gfh_offset + 4] == GFH_MAGIC_FILE_INFO


def verify_gfh_size_field(data: bytes, gfh_offset: int) -> int:
    """读取 GFH 偏移 0x20 处的 size 字段。"""
    return struct.unpack_from("<I", data, gfh_offset + 0x20)[0]


def run_consistency_checks(data: bytes, output_dir: Optional[str] = None) -> Tuple[bool, List[str]]:
    """
    运行完整一致性检查。
    返回 (全部通过, 发现的问题列表)。
    """
    fw_size = len(data)
    issues: List[str] = []
    all_ok = True

    print("=" * 60)
    print("MT6250 固件一致性检查")
    print("=" * 60)

    # 0. 固件整体 SHA256
    fw_hash = sha256(data)
    print(f"\n固件 SHA256: {fw_hash}")
    if fw_hash == KNOWN_FIRMWARE_HASH:
        print("  ✓ 与已知固件匹配")
    else:
        print("  ⚠ 与已知固件不匹配 (可能是不同版本)")

    # 1. 固件大小
    print(f"\n[1] 固件大小: {fw_size:,} bytes = {fw_size / 1024 / 1024:.2f} MB")
    if fw_size != 16 * 1024 * 1024:
        issues.append(f"固件大小 {fw_size} ≠ 16,777,216 (16 MB)")
        all_ok = False
        print(f"  ✗ 期望 16,777,216 bytes (16 MB)")
    else:
        print(f"  ✓ 标准 16 MB")

    # 2. GFH 魔数验证
    print(f"\n[2] GFH 头部魔数验证")
    for p in GFH_PARTITIONS:
        if verify_gfh(data, p["gfh_offset"]):
            gfh_size = verify_gfh_size_field(data, p["gfh_offset"])
            print(f"  ✓ 0x{p['gfh_offset']:08X} ({p['name']}): GFH 有效, size_field=0x{gfh_size:X} ({gfh_size})")
        else:
            issues.append(f"GFH 魔数无效 @ 0x{p['gfh_offset']:08X} ({p['name']})")
            all_ok = False
            print(f"  ✗ 0x{p['gfh_offset']:08X} ({p['name']}): GFH 魔数无效")

    # 3. 分区数据验证
    print(f"\n[3] 分区数据验证")
    for p in GFH_PARTITIONS:
        part_data = data[p["data_offset"]:p["data_offset"] + p["data_size"]]
        actual_size = len(part_data)
        expected_size = p["data_size"]
        fname = p["filename"]

        if actual_size != expected_size:
            issues.append(f"{fname}: 大小 {actual_size} ≠ 期望 {expected_size}")
            all_ok = False
            print(f"  ✗ {fname}: {actual_size:,} ≠ {expected_size:,}")
        else:
            print(f"  ✓ {fname}: {actual_size:,} bytes "
                  f"(0x{p['data_offset']:08X} ~ 0x{p['data_offset'] + actual_size:08X})")

        # SHA256 验证
        expected_hash = KNOWN_HASHES.get(fname)
        if expected_hash:
            actual_hash = sha256(part_data)
            if actual_hash != expected_hash:
                issues.append(f"{fname}: SHA256 不匹配")
                all_ok = False
                print(f"    ✗ SHA256: {actual_hash}")
                print(f"       期望:   {expected_hash}")
            else:
                print(f"    ✓ SHA256 匹配")

    # 4. 分区不重叠检查
    print(f"\n[4] 分区重叠检查")
    ranges = []
    for p in GFH_PARTITIONS:
        ranges.append((p["name"], p["data_offset"], p["data_offset"] + p["data_size"]))

    fat12_parts = find_fat12_partitions(data)
    for fp in fat12_parts:
        ranges.append((fp["name"], fp["offset"], fp["offset"] + fp["size"]))

    # 截断超出固件的 FAT12 分区
    for i in range(len(ranges)):
        n, s, e = ranges[i]
        if e > fw_size:
            ranges[i] = (n, s, fw_size)

    ranges.sort(key=lambda x: x[1])
    for i in range(len(ranges) - 1):
        n1, s1, e1 = ranges[i]
        n2, s2, e2 = ranges[i + 1]
        if e1 > s2:
            # FAT12 User Drive 嵌套在 System Drive 内是正常的
            if "fat12" in n1 and "fat12" in n2:
                print(f"  ✓ {n1:<20} → {n2:<20} (嵌套, 正常)")
                continue
            issues.append(f"重叠: {n1} (0x{s1:08X}~0x{e1:08X}) 与 {n2} (0x{s2:08X}~0x{e2:08X})")
            all_ok = False
            print(f"  ✗ 重叠: {n1} → {n2}")
        else:
            gap = s2 - e1
            gap_s = f"{gap / 1024:.0f} KB" if gap >= 1024 else f"{gap} B"
            print(f"  ✓ {n1:<20} → {n2:<20} 间隙 {gap_s:>8s}")

    # 5. FAT12 分区
    print(f"\n[5] FAT12 分区: 发现 {len(fat12_parts)} 个")
    for fp in fat12_parts:
        print(f"  ✓ 0x{fp['offset']:08X}: {fp['sectors']} 扇区, "
              f"{fp['size'] / 1024:.0f} KB, OEM='{fp['oem']}'")

    # 6. 完整布局
    print(f"\n[6] 完整固件布局")
    layout = [
        ("SF_BOOT 头部",  0x00000000, 0x00000800, ""),
    ]
    for p in GFH_PARTITIONS:
        layout.append((p["desc"], p["data_offset"],
                       p["data_offset"] + p["data_size"], "← 数据"))
    for fp in fat12_parts:
        layout.append((fp["desc"], fp["offset"], fp["offset"] + fp["size"], ""))
    layout.append(("固件末尾", fw_size, fw_size, ""))
    layout.sort(key=lambda x: x[1])

    total_mapped = 0
    for name, start, end, marker in layout:
        sz = end - start
        if sz >= 1024 * 1024:
            sz_s = f"{sz / 1024 / 1024:.2f} MB"
        elif sz >= 1024:
            sz_s = f"{sz / 1024:.0f} KB"
        else:
            sz_s = f"{sz} B"
        end_s = f"0x{end:08X}" if end <= fw_size else "EOF"
        total_mapped += sz
        print(f"  {name:<30} 0x{start:08X} ~ {end_s}  {sz_s:>10s}  {marker}")

    # 7. 间隙汇总
    layout_no_end = [l for l in layout if l[1] != l[2]]
    total_gap = 0
    gap_count = 0
    for i in range(len(layout_no_end) - 1):
        n1, s1, e1, _ = layout_no_end[i]
        n2, s2, _, _ = layout_no_end[i + 1]
        if e1 < s2:
            total_gap += s2 - e1
            gap_count += 1

    print(f"\n  数据区域合计: {total_mapped / 1024 / 1024:.2f} MB")
    print(f"  间隙合计:     {total_gap / 1024 / 1024:.2f} MB ({gap_count} 处)")
    print(f"  固件总计:     {fw_size / 1024 / 1024:.2f} MB")

    return all_ok, issues


def extract_partitions(data: bytes, output_dir: str):
    """提取所有分区到输出目录。"""
    print(f"\n提取分区到: {output_dir}")
    print("-" * 40)

    count = 0
    for p in GFH_PARTITIONS:
        part_data = data[p["data_offset"]:p["data_offset"] + p["data_size"]]
        out_path = os.path.join(output_dir, p["filename"])
        write_file(out_path, part_data)
        print(f"  ✓ {p['filename']:<30s} {len(part_data):>10,} bytes  {p['desc']}")
        count += 1

    fat12_parts = find_fat12_partitions(data)
    for fp in fat12_parts:
        img_data = data[fp["offset"]:fp["offset"] + fp["size"]]
        out_path = os.path.join(output_dir, fp["filename"])
        write_file(out_path, img_data)
        print(f"  ✓ {fp['filename']:<30s} {len(img_data):>10,} bytes  {fp['desc']}")
        count += 1

    return count


def main():
    parser = argparse.ArgumentParser(
        description="MT6250 (MediaTek) 固件分割与一致性校验工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
    python3 mtk6250_split.py firmware.bin                  # 提取到 ./partitions/
    python3 mtk6250_split.py firmware.bin -o ./output      # 指定输出目录
    python3 mtk6250_split.py firmware.bin --verify         # 仅验证, 不提取
    python3 mtk6250_split.py firmware.bin --check          # 同 --verify
        """,
    )
    parser.add_argument("firmware", help="固件 .bin 文件路径")
    parser.add_argument("-o", "--output", default="./partitions",
                        help="输出目录 (默认: ./partitions)")
    parser.add_argument("--verify", "--check", action="store_true",
                        help="仅运行一致性检查, 不提取文件")
    args = parser.parse_args()

    if not os.path.exists(args.firmware):
        print(f"错误: 文件不存在: {args.firmware}")
        sys.exit(1)

    print(f"MT6250 固件分割工具")
    print(f"文件: {args.firmware}")
    data = read_file(args.firmware)

    # 运行一致性检查
    all_ok, issues = run_consistency_checks(data)

    if not args.verify:
        count = extract_partitions(data, args.output)
        print(f"\n✓ 提取完成, 共 {count} 个文件")

    if all_ok:
        print(f"\n✓ 一致性检查全部通过")
    else:
        print(f"\n✗ 一致性检查发现 {len(issues)} 个问题:")
        for issue in issues:
            print(f"  - {issue}")
        sys.exit(1)


if __name__ == "__main__":
    main()
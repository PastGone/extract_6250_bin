#!/usr/bin/env python3
"""
FAT12 FFS 文件系统提取工具
==========================
从 MT6250 固件的 FAT12 分区中提取完整文件系统。
MTK 使用标准 FAT12 格式, OEM 名称为 "FileSys "。

FAT12 布局:
  ┌──────────────┬──────────┬──────────┬──────────┐
  │ Boot Sector  │ FAT 表   │ 根目录   │ 数据区   │
  │ (512 B)      │ (5 扇区) │ (128 条目)│ (剩余)   │
  └──────────────┴──────────┴──────────┴──────────┘

两个 FAT12 分区:
  System Drive (0xEABC00): 2832 扇区, 1.38 MB, 簇大小 1024B
    - NVRAM 数据 (IMEI, 校准数据)
    - Java 应用注册信息
    - 安全策略文件
    - WAP/MMS 配置
  User Drive (0xECAE00):   200 扇区, 100 KB, 簇大小 512B
    - 用户文件 (几乎为空)

磨损均衡处理:
  - 根目录可能被移到数据区起始位置
  - FAT 表中的 0xEFCD 标记表示无效簇
  - 实际数据位置 = 数据区起始 + (cluster - 2) * cluster_size

用法:
    python3 fat12_extract.py <fat12.img> [--output <dir>]
    python3 fat12_extract.py firmware.bin --fat-offset 0xEABC00
"""

import struct
import os
import sys
import argparse
from typing import List, Dict, Optional, Tuple


# FAT12 目录条目属性
ATTR_READ_ONLY = 0x01
ATTR_HIDDEN = 0x02
ATTR_SYSTEM = 0x04
ATTR_VOLUME_ID = 0x08
ATTR_DIRECTORY = 0x10
ATTR_ARCHIVE = 0x20
ATTR_LFN = 0x0F  # 长文件名


class Fat12FS:
    """FAT12 文件系统解析器。"""

    def __init__(self, data: bytes, offset: int = 0):
        self.data = data
        self.offset = offset
        self._parse_bpb()

    def _parse_bpb(self):
        """解析 BIOS Parameter Block。"""
        d = self.data[self.offset:]

        if d[0] != 0xEB or d[2] != 0x90:
            raise ValueError("不是有效的 FAT12 引导扇区")

        self.oem = d[3:11].decode('ascii', errors='replace').strip()
        self.sector_size = struct.unpack_from('<H', d, 11)[0]
        self.cluster_size = struct.unpack_from('B', d, 13)[0]  # 扇区/簇
        self.reserved_sectors = struct.unpack_from('<H', d, 14)[0]
        self.num_fats = d[16]
        self.root_entries = struct.unpack_from('<H', d, 17)[0]
        self.total_sectors = struct.unpack_from('<H', d, 19)[0]
        self.media = d[21]
        self.fat_size = struct.unpack_from('<H', d, 22)[0]  # 扇区

        self.bytes_per_cluster = self.cluster_size * self.sector_size

        # 计算关键偏移
        self.fat_offset = self.offset + self.reserved_sectors * self.sector_size
        self.root_offset = self.fat_offset + self.num_fats * self.fat_size * self.sector_size
        self.root_size = self.root_entries * 32
        self.data_offset = self.root_offset + self.root_size

        # 有效数据范围
        self.effective_end = min(
            self.offset + self.total_sectors * self.sector_size,
            len(self.data)
        )

    def info(self) -> str:
        """返回文件系统信息字符串。"""
        lines = [
            f"OEM 名称:      '{self.oem}'",
            f"扇区大小:      {self.sector_size} bytes",
            f"簇大小:        {self.cluster_size} 扇区 ({self.bytes_per_cluster} bytes)",
            f"保留扇区:      {self.reserved_sectors}",
            f"FAT 数量:      {self.num_fats}",
            f"根目录条目:    {self.root_entries}",
            f"总扇区:        {self.total_sectors}",
            f"FAT 大小:      {self.fat_size} 扇区",
            f"总大小:        {self.total_sectors * self.sector_size:,} bytes "
            f"({self.total_sectors * self.sector_size / 1024:.0f} KB)",
            f"",
            f"FAT 偏移:      0x{self.fat_offset:X}",
            f"根目录偏移:    0x{self.root_offset:X}",
            f"数据区偏移:    0x{self.data_offset:X}",
        ]
        return '\n'.join(lines)

    def read_dir_entries(self, offset: int) -> List[dict]:
        """读取目录条目列表。"""
        entries = []
        lfn_buffer = ""

        for i in range(self.root_entries):
            pos = offset + i * 32
            if pos + 32 > len(self.data):
                break

            entry = self.data[pos:pos + 32]

            # 空条目: 结束
            if entry[0] == 0x00:
                break

            # 已删除条目
            if entry[0] == 0xE5:
                lfn_buffer = ""
                continue

            attr = entry[11]

            # 长文件名条目
            if attr == ATTR_LFN:
                seq = entry[0] & 0x3F
                # 最后一段标记
                if entry[0] & 0x40:
                    lfn_buffer = ""
                # 读取 Unicode 字符
                name1 = entry[1:11].decode('utf-16-le', errors='replace')
                name2 = entry[14:26].decode('utf-16-le', errors='replace')
                name3 = entry[28:32].decode('utf-16-le', errors='replace')
                lfn_buffer = name1 + name2 + name3 + lfn_buffer
                continue

            # 短文件名
            name = entry[0:8].rstrip(b'\x20').decode('ascii', errors='replace')
            ext = entry[8:11].rstrip(b'\x20').decode('ascii', errors='replace')

            fullname = lfn_buffer.strip('\x00').replace('\x00', '') if lfn_buffer \
                else (f"{name}.{ext}" if ext else name)
            lfn_buffer = ""

            first_cluster = struct.unpack_from('<H', entry, 26)[0]
            file_size = struct.unpack_from('<I', entry, 28)[0]
            is_dir = (attr & ATTR_DIRECTORY) != 0

            entries.append({
                'name': fullname,
                'first_cluster': first_cluster,
                'size': file_size,
                'is_dir': is_dir,
                'attr': attr,
                'offset': pos,
            })

        return entries

    def read_fat_entry(self, cluster: int) -> int:
        """读取 FAT12 表中的一个条目。"""
        fat_pos = self.fat_offset + (cluster * 3) // 2
        if fat_pos + 2 > len(self.data):
            return 0xFFF

        val = struct.unpack_from('<H', self.data, fat_pos)[0]
        if cluster & 1:
            val >>= 4
        else:
            val &= 0xFFF

        return val

    def get_cluster_chain(self, start_cluster: int) -> List[int]:
        """获取簇链。"""
        chain = []
        cluster = start_cluster
        visited = set()

        while cluster >= 2 and cluster < 0xFF0:
            if cluster in visited:
                break
            visited.add(cluster)
            chain.append(cluster)
            cluster = self.read_fat_entry(cluster)

        return chain

    def cluster_to_offset(self, cluster: int) -> int:
        """将逻辑簇号转换为物理偏移。"""
        return self.data_offset + (cluster - 2) * self.bytes_per_cluster

    def read_file(self, start_cluster: int, size: int) -> bytes:
        """读取文件内容。"""
        # 对于小文件 (<= 1 cluster), 直接读取
        if size <= self.bytes_per_cluster:
            offset = self.cluster_to_offset(start_cluster)
            return self.data[offset:offset + size]

        # 大文件: 遍历簇链
        chain = self.get_cluster_chain(start_cluster)
        result = bytearray()
        remaining = size

        for cluster in chain:
            offset = self.cluster_to_offset(cluster)
            chunk = min(remaining, self.bytes_per_cluster)
            if offset + chunk > len(self.data):
                break
            result.extend(self.data[offset:offset + chunk])
            remaining -= chunk
            if remaining <= 0:
                break

        return bytes(result[:size])

    def extract_all(self, output_dir: str) -> List[dict]:
        """递归提取所有文件和目录。"""
        os.makedirs(output_dir, exist_ok=True)
        return self._extract_dir(self.root_offset, output_dir, "")

    def _extract_dir(self, dir_offset: int, base_dir: str,
                     path_prefix: str = "") -> List[dict]:
        """递归提取目录内容。"""
        entries = self.read_dir_entries(dir_offset)
        results = []

        for entry in entries:
            if entry['name'] in ('.', '..'):
                continue

            full_path = os.path.join(path_prefix, entry['name'])

            if entry['is_dir']:
                # 创建子目录
                sub_dir = os.path.join(base_dir, full_path)
                os.makedirs(sub_dir, exist_ok=True)

                # 递归提取子目录内容
                if entry['first_cluster'] >= 2:
                    sub_offset = self.cluster_to_offset(entry['first_cluster'])
                    results.extend(
                        self._extract_dir(sub_offset, base_dir, full_path)
                    )

                results.append({
                    'name': entry['name'],
                    'path': full_path,
                    'is_dir': True,
                    'size': 0,
                })
            else:
                # 提取文件
                file_path = os.path.join(base_dir, full_path)
                os.makedirs(os.path.dirname(file_path), exist_ok=True)

                if entry['first_cluster'] >= 2 and entry['size'] > 0:
                    file_data = self.read_file(entry['first_cluster'],
                                               entry['size'])
                    with open(file_path, 'wb') as f:
                        f.write(file_data)
                else:
                    # 空文件
                    with open(file_path, 'wb') as f:
                        pass

                results.append({
                    'name': entry['name'],
                    'path': full_path,
                    'is_dir': False,
                    'size': entry['size'],
                })

        return results


def main():
    parser = argparse.ArgumentParser(
        description="MT6250 FAT12 FFS 文件系统提取工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
    python3 fat12_extract.py fat12_system.img
    python3 fat12_extract.py fat12_system.img -o ./ffs_output
    python3 fat12_extract.py firmware.bin --fat-offset 0xEABC00
        """,
    )
    parser.add_argument("input", help="FAT12 分区镜像 (.img)")
    parser.add_argument("-o", "--output", default="./ffs_extracted",
                        help="输出目录 (默认: ./ffs_extracted)")
    parser.add_argument("--fat-offset", default=None,
                        help="FAT12 分区在固件中的偏移")
    parser.add_argument("--list", action="store_true",
                        help="仅列出文件, 不提取")
    args = parser.parse_args()

    with open(args.input, 'rb') as f:
        data = f.read()

    offset = 0
    if args.fat_offset:
        offset = int(args.fat_offset, 16) if args.fat_offset.startswith('0x') \
            else int(args.fat_offset)

    print(f"输入文件: {args.input}")
    print(f"文件大小: {len(data):,} bytes")
    if offset:
        print(f"FAT12 偏移: 0x{offset:08X}")

    try:
        fs = Fat12FS(data, offset)
    except ValueError as e:
        print(f"错误: {e}")
        sys.exit(1)

    print(f"\n{fs.info()}")

    # 读取根目录
    root_entries = fs.read_dir_entries(fs.root_offset)
    print(f"\n根目录 ({len(root_entries)} 个条目):")

    # 按类别统计
    categories = {
        'nvram': [], 'java_app': [], 'security': [],
        'system_config': [], 'checksum': [], 'app_data': [], 'other': []
    }

    for entry in root_entries:
        name = entry['name'].upper()
        if name in ('.', '..'):
            continue
        if entry['is_dir']:
            for cat in categories:
                if cat.upper() in name:
                    categories[cat].append(entry)
                    break
            else:
                categories['other'].append(entry)
        else:
            # 按文件名分类
            if any(kw in name for kw in ['CHKSUM', 'CHECK', 'SECCHK']):
                categories['checksum'].append(entry)
            elif any(kw in name for kw in ['MXF', 'CONFIG', 'INDEX', 'IDZ']):
                categories['system_config'].append(entry)
            elif any(kw in name for kw in ['POLICY', '_TCK', '_MAIN']):
                categories['security'].append(entry)
            elif any(kw in name for kw in ['HIS_IMEI', 'ST33', 'MP0', 'HIST']):
                categories['nvram'].append(entry)
            elif any(kw in name for kw in ['MIDS', 'SUITE', 'JAR', 'SETTINGS',
                                            '.ICON', 'MANAGER']):
                categories['java_app'].append(entry)
            elif any(kw in name for kw in ['SAVE', 'TMP', 'QUEUE', 'STORE',
                                            'ATOMIC', 'COOKIE']):
                categories['app_data'].append(entry)
            else:
                categories['other'].append(entry)

    total_files = 0
    for cat, entries in categories.items():
        if entries:
            print(f"\n  [{cat}] ({len(entries)} 个):")
            for e in entries:
                marker = "[DIR]" if e['is_dir'] else "[FILE]"
                size_str = f"{e['size']:,} bytes" if not e['is_dir'] else ""
                print(f"    {marker:<6s} {e['name']:<35s} {size_str}")
                if not e['is_dir']:
                    total_files += 1

    print(f"\n总计: {total_files} 个文件, {len(root_entries)} 个条目")

    if args.list:
        return

    # 提取所有文件
    print(f"\n开始提取...")
    results = fs.extract_all(args.output)

    files = [r for r in results if not r['is_dir']]
    dirs = [r for r in results if r['is_dir']]
    total_size = sum(r['size'] for r in files)

    print(f"\n✓ 提取完成!")
    print(f"  目录: {len(dirs)} 个")
    print(f"  文件: {len(files)} 个")
    print(f"  总大小: {total_size:,} bytes ({total_size / 1024:.0f} KB)")
    print(f"  输出目录: {args.output}")


if __name__ == '__main__':
    main()
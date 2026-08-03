// MT6250 固件分割工具 (Go)
//
// 适用于 AHONG50_11B_MT6250 系列功能手机固件 (MediaTek MT6250 SoC)。
// 解析 GFH (General File Header) 分区表，提取各分区并做一致性校验。
//
// 用法:
//
//	go run mtk6250_split.go <firmware.bin> [--output <dir>] [--verify]
//
// 编译:
//
//	go build -o mtk6250_split mtk6250_split.go
//
// 输出文件:
//
//	01_bootloader.bin      - Bootloader (ARM 向量表 + 初始化代码)
//	02_maui_kernel.bin     - MAUI/Nucleus RTOS 内核
//	03_rom_filesystem.bin  - ROM 文件系统
//	04_extra_section.bin   - 扩展段 (LZMA + ALICE 压缩代码)
//	05_fat12_system.img    - FAT12 系统盘
//	06_fat12_user.img      - FAT12 用户盘
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ============================================================
// 分区定义
// ============================================================

type Partition struct {
	Name       string
	GFHOffset  int64
	DataOffset int64
	DataSize   int64
	Filename   string
	Desc       string
}

var partitions = []Partition{
	{
		Name:       "bootloader",
		GFHOffset:  0x00000800,
		DataOffset: 0x0000098C, // GFH链: 396 bytes
		DataSize:   8544,       // GFH field 0x20: 8576, minus 32
		Filename:   "01_bootloader.bin",
		Desc:       "Bootloader (ARM 向量表 + 初始化代码)",
	},
	{
		Name:       "maui_kernel",
		GFHOffset:  0x00008000,
		DataOffset: 0x00008060, // GFH链: 96 bytes
		DataSize:   25216,      // GFH field 0x20: 25248, minus 32
		Filename:   "02_maui_kernel.bin",
		Desc:       "MAUI / Nucleus PLUS RTOS 内核",
	},
	{
		Name:       "rom_filesystem",
		GFHOffset:  0x00020000,
		DataOffset: 0x00020300, // GFH链: 768 bytes
		DataSize:   8736432,    // GFH field 0x20: 8736432
		Filename:   "03_rom_filesystem.bin",
		Desc:       "ROM 文件系统 (图片/音频/字体/JAR)",
	},
	{
		Name:       "extra_section",
		GFHOffset:  0x008752B0,
		DataOffset: 0x008752E8, // GFH链: 56 bytes
		DataSize:   5650248,    // GFH field 0x20: 5650248
		Filename:   "04_extra_section.bin",
		Desc:       "扩展段 (LZMA段 + ALICE 压缩代码)",
	},
}

// 已知 SHA256 校验值
var knownHashes = map[string]string{
	"01_bootloader.bin":     "d67e87c8764a192c469e9eef35e636c4e45c15b849a66b6b5ffeffe81b63d155",
	"02_maui_kernel.bin":    "e1ba08f469b1b0c40be7a12a3297898f61f7fc1f53175a1d2db43adb52bd81f5",
	"03_rom_filesystem.bin": "6bdb8b2dc9d2cfd1c8efcfbb0cefc67e0faa0ed59d2ba37a9d52c74e4d6f6125",
	"04_extra_section.bin":  "f69bc0c7f1869106df3b5e3ecf49d4fb7bc852d574748a4ce71d9ad2f42587e8",
}

var knownFirmwareHash = "a3e3cb561b5fa82cfe55e28a7b7c43b90ff1dd07f7c9d2e1f881c32968e4bd31"

var gfhMagic = []byte{0x4D, 0x4D, 0x4D, 0x01} // "MMM\x01"

// ============================================================
// FAT12 分区
// ============================================================

type Fat12Partition struct {
	Name       string
	Offset     int64
	Size       int64
	Sectors    uint16
	SectorSize uint16
	ClusterSz  uint8
	OEM        string
	Filename   string
	Desc       string
}

func findFat12Partitions(data []byte) []Fat12Partition {
	var parts []Fat12Partition
	for pos := 0; pos < len(data)-512; pos++ {
		if data[pos] == 0xEB && data[pos+2] == 0x90 {
			oem := string(bytes.TrimSpace(data[pos+3 : pos+11]))
			if oem == "FileSys" {
				sectorSize := binary.LittleEndian.Uint16(data[pos+11:])
				clusterSize := data[pos+13]
				totalSectors := binary.LittleEndian.Uint16(data[pos+19:])
				if sectorSize == 512 && totalSectors > 0 {
					parts = append(parts, Fat12Partition{
						Offset:     int64(pos),
						Size:       int64(totalSectors) * int64(sectorSize),
						Sectors:    totalSectors,
						SectorSize: sectorSize,
						ClusterSz:  clusterSize,
						OEM:        oem,
					})
				}
			}
		}
	}

	for i := range parts {
		kind := "system"
		desc := "FAT12 系统盘 (NVRAM/Java配置)"
		if i == 1 {
			kind = "user"
			desc = "FAT12 用户盘"
		}
		parts[i].Name = fmt.Sprintf("fat12_%s", kind)
		parts[i].Filename = fmt.Sprintf("0%d_fat12_%s.img", i+5, kind)
		parts[i].Desc = desc
	}
	return parts
}

// ============================================================
// 工具函数
// ============================================================

func sha256Sum(data []byte) string {
	h := sha256.Sum256(data)
	return fmt.Sprintf("%x", h)
}

func verifyGFH(data []byte, offset int64) bool {
	if offset+4 > int64(len(data)) {
		return false
	}
	return bytes.Equal(data[offset:offset+4], gfhMagic)
}

func readGFHSizeField(data []byte, offset int64) uint32 {
	if offset+0x24 > int64(len(data)) {
		return 0
	}
	return binary.LittleEndian.Uint32(data[offset+0x20:])
}

// ============================================================
// 一致性检查
// ============================================================

func runConsistencyChecks(data []byte) (bool, []string) {
	fwSize := int64(len(data))
	var issues []string
	allOK := true

	fmt.Println(strings.Repeat("=", 60))
	fmt.Println("MT6250 固件一致性检查")
	fmt.Println(strings.Repeat("=", 60))

	// 0. 固件整体 SHA256
	fwHash := sha256Sum(data)
	fmt.Printf("\n固件 SHA256: %s\n", fwHash)
	if fwHash == knownFirmwareHash {
		fmt.Println("  ✓ 与已知固件匹配")
	} else {
		fmt.Println("  ⚠ 与已知固件不匹配 (可能是不同版本)")
	}

	// 1. 固件大小
	fmt.Printf("\n[1] 固件大小: %d bytes = %.2f MB\n", fwSize, float64(fwSize)/1024/1024)
	if fwSize != 16*1024*1024 {
		issues = append(issues, fmt.Sprintf("固件大小 %d ≠ 16,777,216 (16 MB)", fwSize))
		allOK = false
		fmt.Println("  ✗ 期望 16,777,216 bytes (16 MB)")
	} else {
		fmt.Println("  ✓ 标准 16 MB")
	}

	// 2. GFH 魔数验证
	fmt.Println("\n[2] GFH 头部魔数验证")
	for _, p := range partitions {
		if verifyGFH(data, p.GFHOffset) {
			sz := readGFHSizeField(data, p.GFHOffset)
			fmt.Printf("  ✓ 0x%08X (%s): GFH 有效, size_field=0x%X (%d)\n",
				p.GFHOffset, p.Name, sz, sz)
		} else {
			issues = append(issues,
				fmt.Sprintf("GFH 魔数无效 @ 0x%08X (%s)", p.GFHOffset, p.Name))
			allOK = false
			fmt.Printf("  ✗ 0x%08X (%s): GFH 魔数无效\n", p.GFHOffset, p.Name)
		}
	}

	// 3. 分区数据验证
	fmt.Println("\n[3] 分区数据验证")
	for _, p := range partitions {
		end := p.DataOffset + p.DataSize
		if end > fwSize {
			issues = append(issues, fmt.Sprintf("%s: 超出固件范围", p.Filename))
			allOK = false
			fmt.Printf("  ✗ %s: 超出固件范围\n", p.Filename)
			continue
		}
		partData := data[p.DataOffset:end]
		fmt.Printf("  ✓ %s: %d bytes (0x%08X ~ 0x%08X)\n",
			p.Filename, len(partData), p.DataOffset, end)

		if expectedHash, ok := knownHashes[p.Filename]; ok {
			actualHash := sha256Sum(partData)
			if actualHash != expectedHash {
				issues = append(issues, fmt.Sprintf("%s: SHA256 不匹配", p.Filename))
				allOK = false
				fmt.Printf("    ✗ SHA256: %s\n", actualHash)
				fmt.Printf("       期望:   %s\n", expectedHash)
			} else {
				fmt.Println("    ✓ SHA256 匹配")
			}
		}
	}

	// 4. 分区重叠检查
	fmt.Println("\n[4] 分区重叠检查")
	type rng struct {
		name  string
		start int64
		end   int64
	}
	var ranges []rng
	for _, p := range partitions {
		ranges = append(ranges, rng{p.Name, p.DataOffset, p.DataOffset + p.DataSize})
	}

	fat12Parts := findFat12Partitions(data)
	for _, fp := range fat12Parts {
		// FAT12 分区不能超出固件范围
		effectiveEnd := fp.Offset + fp.Size
		if effectiveEnd > fwSize {
			effectiveEnd = fwSize
		}
		ranges = append(ranges, rng{fp.Name, fp.Offset, effectiveEnd})
	}

	sort.Slice(ranges, func(i, j int) bool { return ranges[i].start < ranges[j].start })

	for i := 0; i < len(ranges)-1; i++ {
		r1, r2 := ranges[i], ranges[i+1]
		if r1.end > r2.start {
			// FAT12 嵌套是正常的 (User Drive 在 System Drive 区域内)
			if r1.name == "fat12_system" && r2.name == "fat12_user" {
				fmt.Printf("  ✓ %-20s → %-20s (嵌套, 正常)\n", r1.name, r2.name)
				continue
			}
			issues = append(issues,
				fmt.Sprintf("重叠: %s (0x%X~0x%X) 与 %s (0x%X~0x%X)",
					r1.name, r1.start, r1.end, r2.name, r2.start, r2.end))
			allOK = false
			fmt.Printf("  ✗ 重叠: %s → %s\n", r1.name, r2.name)
		} else {
			gap := r2.start - r1.end
			gapStr := fmt.Sprintf("%d B", gap)
			if gap >= 1024 {
				gapStr = fmt.Sprintf("%d KB", gap/1024)
			}
			fmt.Printf("  ✓ %-20s → %-20s 间隙 %s\n", r1.name, r2.name, gapStr)
		}
	}

	// 5. FAT12 分区
	fmt.Printf("\n[5] FAT12 分区: 发现 %d 个\n", len(fat12Parts))
	for _, fp := range fat12Parts {
		fmt.Printf("  ✓ 0x%08X: %d 扇区, %.0f KB, OEM='%s'\n",
			fp.Offset, fp.Sectors, float64(fp.Size)/1024, fp.OEM)
	}

	// 6. 完整布局
	fmt.Println("\n[6] 完整固件布局")
	type layoutItem struct {
		name   string
		start  int64
		end    int64
		marker string
	}
	var layout []layoutItem
	layout = append(layout, layoutItem{"SF_BOOT 头部", 0, 0x800, ""})
	for _, p := range partitions {
		layout = append(layout, layoutItem{p.Desc, p.DataOffset, p.DataOffset + p.DataSize, "← 数据"})
	}
	for _, fp := range fat12Parts {
		effEnd := fp.Offset + fp.Size
		if effEnd > fwSize {
			effEnd = fwSize
		}
		layout = append(layout, layoutItem{fp.Desc, fp.Offset, effEnd, ""})
	}
	layout = append(layout, layoutItem{"固件末尾", fwSize, fwSize, ""})
	sort.Slice(layout, func(i, j int) bool { return layout[i].start < layout[j].start })

	var totalMapped int64
	for _, l := range layout {
		sz := l.end - l.start
		totalMapped += sz
		szStr := formatSize(sz)
		endStr := fmt.Sprintf("0x%08X", l.end)
		fmt.Printf("  %-30s 0x%08X ~ %s  %10s  %s\n",
			l.name, l.start, endStr, szStr, l.marker)
	}

	// 间隙汇总
	layoutNoEnd := layout[:len(layout)-1]
	var totalGap int64
	gapCount := 0
	for i := 0; i < len(layoutNoEnd)-1; i++ {
		if layoutNoEnd[i].end < layoutNoEnd[i+1].start {
			totalGap += layoutNoEnd[i+1].start - layoutNoEnd[i].end
			gapCount++
		}
	}
	fmt.Printf("\n  数据区域合计: %.2f MB\n", float64(totalMapped)/1024/1024)
	fmt.Printf("  间隙合计:     %.2f MB (%d 处)\n", float64(totalGap)/1024/1024, gapCount)
	fmt.Printf("  固件总计:     %.2f MB\n", float64(fwSize)/1024/1024)

	return allOK, issues
}

func formatSize(sz int64) string {
	if sz >= 1024*1024 {
		return fmt.Sprintf("%.2f MB", float64(sz)/1024/1024)
	}
	if sz >= 1024 {
		return fmt.Sprintf("%d KB", sz/1024)
	}
	return fmt.Sprintf("%d B", sz)
}

// ============================================================
// 提取分区
// ============================================================

func extractPartitions(data []byte, outputDir string) int {
	fmt.Printf("\n提取分区到: %s\n", outputDir)
	fmt.Println(strings.Repeat("-", 40))

	if err := os.MkdirAll(outputDir, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "错误: 无法创建输出目录: %v\n", err)
		os.Exit(1)
	}

	count := 0
	for _, p := range partitions {
		partData := data[p.DataOffset : p.DataOffset+p.DataSize]
		outPath := filepath.Join(outputDir, p.Filename)
		if err := os.WriteFile(outPath, partData, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "  ✗ %s: 写入失败: %v\n", p.Filename, err)
			continue
		}
		fmt.Printf("  ✓ %-30s %10d bytes  %s\n", p.Filename, len(partData), p.Desc)
		count++
	}

	fat12Parts := findFat12Partitions(data)
	for _, fp := range fat12Parts {
		effEnd := fp.Offset + fp.Size
		if effEnd > int64(len(data)) {
			effEnd = int64(len(data))
		}
		imgData := data[fp.Offset:effEnd]
		outPath := filepath.Join(outputDir, fp.Filename)
		if err := os.WriteFile(outPath, imgData, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "  ✗ %s: 写入失败: %v\n", fp.Filename, err)
			continue
		}
		fmt.Printf("  ✓ %-30s %10d bytes  %s\n", fp.Filename, len(imgData), fp.Desc)
		count++
	}
	return count
}

// ============================================================
// 入口
// ============================================================

func main() {
	outputDir := flag.String("o", "./partitions", "输出目录")
	outputDirShort := flag.String("output", "", "输出目录 (同 -o)")
	verifyOnly := flag.Bool("verify", false, "仅验证, 不提取")
	checkOnly := flag.Bool("check", false, "同 --verify")
	flag.Parse()

	if *outputDirShort != "" {
		*outputDir = *outputDirShort
	}
	verify := *verifyOnly || *checkOnly

	if flag.NArg() < 1 {
		fmt.Fprintf(os.Stderr, "用法: %s <firmware.bin> [--output <dir>] [--verify]\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "示例:\n")
		fmt.Fprintf(os.Stderr, "  %s firmware.bin\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s firmware.bin -o ./partitions\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s firmware.bin --verify\n", os.Args[0])
		os.Exit(1)
	}

	fwPath := flag.Arg(0)
	data, err := os.ReadFile(fwPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: 无法读取固件文件: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("MT6250 固件分割工具 (Go)\n")
	fmt.Printf("文件: %s\n", fwPath)

	allOK, issues := runConsistencyChecks(data)

	if !verify {
		count := extractPartitions(data, *outputDir)
		fmt.Printf("\n✓ 提取完成, 共 %d 个文件\n", count)
	}

	if allOK {
		fmt.Println("\n✓ 一致性检查全部通过")
	} else {
		fmt.Printf("\n✗ 一致性检查发现 %d 个问题:\n", len(issues))
		for _, issue := range issues {
			fmt.Printf("  - %s\n", issue)
		}
		os.Exit(1)
	}
}


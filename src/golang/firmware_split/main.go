package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ============================================================
// GFH 分区定义
// ============================================================
// 每个分区包含: 名称, GFH偏移, 数据起始偏移, 数据大小, 输出文件名, 描述
// 数据起始偏移 = GFH偏移 + GFH头部链长度
// 数据大小 = GFH偏移0x20处的size字段 - 对齐值

type GfhPartition struct {
	Name       string
	GfhOffset  uint32
	DataOffset uint32
	DataSize   uint32
	Filename   string
	Desc       string
}

var gfhPartitions = []GfhPartition{
	{
		Name:       "bootloader",
		GfhOffset:  0x00000800,
		DataOffset: 0x0000098C, // GFH链: 0x800→0x98C (396 bytes)
		DataSize:   8544,       // GFH field 0x20: 8576, minus 32 align
		Filename:   "01_bootloader.bin",
		Desc:       "Bootloader (ARM 向量表 + 初始化代码)",
	},
	{
		Name:       "maui_kernel",
		GfhOffset:  0x00008000,
		DataOffset: 0x00008060, // GFH链: 0x8000→0x8060 (96 bytes)
		DataSize:   25216,      // GFH field 0x20: 25248, minus 32 align
		Filename:   "02_maui_kernel.bin",
		Desc:       "MAUI / Nucleus PLUS RTOS 内核",
	},
	{
		Name:       "rom_filesystem",
		GfhOffset:  0x00020000,
		DataOffset: 0x00020300, // GFH链: 0x20000→0x20300 (768 bytes)
		DataSize:   8736432,    // GFH field 0x20: 8736432
		Filename:   "03_rom_filesystem.bin",
		Desc:       "ROM 文件系统 (图片/音频/字体/JAR)",
	},
	{
		Name:       "extra_section",
		GfhOffset:  0x008752B0,
		DataOffset: 0x008752E8, // GFH链: 0x8752B0→0x8752E8 (56 bytes)
		DataSize:   5650248,    // GFH field 0x20: 5650248
		Filename:   "04_extra_section.bin",
		Desc:       "扩展段 (LZMA段 + ALICE 压缩代码)",
	},
}

// 已知 SHA256 校验值 (用于一致性验证)
var knownHashes = map[string]string{
	"01_bootloader.bin":     "d67e87c8764a192c469e9eef35e636c4e45c15b849a66b6b5ffeffe81b63d155",
	"02_maui_kernel.bin":    "e1ba08f469b1b0c40be7a12a3297898f61f7fc1f53175a1d2db43adb52bd81f5",
	"03_rom_filesystem.bin": "6bdb8b2dc9d2cfd1c8efcfbb0cefc67e0faa0ed59d2ba37a9d52c74e4d6f6125",
	"04_extra_section.bin":  "f69bc0c7f1869106df3b5e3ecf49d4fb7bc852d574748a4ce71d9ad2f42587e8",
}

// 固件整体 SHA256 (用于快速验证)
const knownFirmwareHash = "a3e3cb561b5fa82cfe55e28a7b7c43b90ff1dd07f7c9d2e1f881c32968e4bd31"

// GFH 魔数: "MMM\x01"
var gfhMagicFileInfo = []byte{0x4D, 0x4D, 0x4D, 0x01}

// Fat12Partition 描述扫描到的 FAT12 分区
type Fat12Partition struct {
	Offset      int
	Size        int
	Sectors     int
	SectorSize  int
	ClusterSize int
	Oem         string
	Name        string
	Filename    string
	Desc        string
}

// ============================================================
// 文件 I/O 辅助函数
// ============================================================

// findProjectRoot 从输入文件目录向上遍历，找到包含 extract_result/go/ 的项目根目录
// 如果找不到，返回输入文件所在目录
func findProjectRoot(inputPath string) string {
	dir := filepath.Dir(inputPath)
	for {
		if _, err := os.Stat(filepath.Join(dir, "extract_result", "go")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return filepath.Dir(inputPath)
}

func readFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func writeFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// sha256Hex 计算数据的 SHA256 并返回十六进制字符串
func sha256Hex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// ============================================================
// FAT12 分区扫描
// ============================================================

// findFat12Partitions 扫描固件中的 FAT12 分区 (OEM 名称 'FileSys ')
func findFat12Partitions(data []byte) []Fat12Partition {
	var partitions []Fat12Partition
	dataLen := len(data)
	pos := 0

	for pos < dataLen-512 {
		if data[pos] == 0xEB && data[pos+2] == 0x90 {
			// 读取 OEM 名称 (8 字节)
			oemBytes := data[pos+3 : pos+11]
			oem := strings.TrimSpace(string(oemBytes))

			if oem == "FileSys" {
				sectorSize := int(binary.LittleEndian.Uint16(data[pos+11:]))
				clusterSize := int(data[pos+13])
				totalSectors := int(binary.LittleEndian.Uint16(data[pos+19:]))

				if sectorSize == 512 && totalSectors > 0 && totalSectors < 100000 {
					partitions = append(partitions, Fat12Partition{
						Offset:      pos,
						Size:        totalSectors * sectorSize,
						Sectors:     totalSectors,
						SectorSize:  sectorSize,
						ClusterSize: clusterSize,
						Oem:         oem,
					})
				}
			}
		}
		pos++
	}

	// 命名
	for i := range partitions {
		kind := "system"
		desc := "FAT12 系统盘 (NVRAM/Java配置)"
		if i > 0 {
			kind = "user"
			desc = "FAT12 用户盘"
		}
		partitions[i].Name = fmt.Sprintf("fat12_%s", kind)
		partitions[i].Filename = fmt.Sprintf("0%d_fat12_%s.img", i+5, kind)
		partitions[i].Desc = desc
	}

	return partitions
}

// ============================================================
// GFH 验证
// ============================================================

// verifyGfh 验证 GFH 头部魔数
func verifyGfh(data []byte, gfhOffset uint32) bool {
	if gfhOffset+4 > uint32(len(data)) {
		return false
	}
	return string(data[gfhOffset:gfhOffset+4]) == string(gfhMagicFileInfo)
}

// verifyGfhSizeField 读取 GFH 偏移 0x20 处的 size 字段
func verifyGfhSizeField(data []byte, gfhOffset uint32) uint32 {
	return binary.LittleEndian.Uint32(data[gfhOffset+0x20:])
}

// ============================================================
// 一致性检查
// ============================================================

// rangeInfo 描述一个区间, 用于重叠检测
type rangeInfo struct {
	Name  string
	Start uint32
	End   uint32
}

// runConsistencyChecks 运行完整一致性检查
// 返回 (全部通过, 发现的问题列表)
func runConsistencyChecks(data []byte) (bool, []string) {
	fwSize := len(data)
	var issues []string
	allOk := true

	fmt.Println(strings.Repeat("=", 60))
	fmt.Println("MT6250 固件一致性检查")
	fmt.Println(strings.Repeat("=", 60))

	// 0. 固件整体 SHA256
	fwHash := sha256Hex(data)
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
		allOk = false
		fmt.Printf("  ✗ 期望 16,777,216 bytes (16 MB)\n")
	} else {
		fmt.Printf("  ✓ 标准 16 MB\n")
	}

	// 2. GFH 魔数验证
	fmt.Println("\n[2] GFH 头部魔数验证")
	for _, p := range gfhPartitions {
		if verifyGfh(data, p.GfhOffset) {
			gfhSize := verifyGfhSizeField(data, p.GfhOffset)
			fmt.Printf("  ✓ 0x%08X (%s): GFH 有效, size_field=0x%X (%d)\n",
				p.GfhOffset, p.Name, gfhSize, gfhSize)
		} else {
			issues = append(issues, fmt.Sprintf("GFH 魔数无效 @ 0x%08X (%s)", p.GfhOffset, p.Name))
			allOk = false
			fmt.Printf("  ✗ 0x%08X (%s): GFH 魔数无效\n", p.GfhOffset, p.Name)
		}
	}

	// 3. 分区数据验证
	fmt.Println("\n[3] 分区数据验证")
	for _, p := range gfhPartitions {
		end := p.DataOffset + p.DataSize
		if end > uint32(len(data)) {
			end = uint32(len(data))
		}
		partData := data[p.DataOffset:end]
		actualSize := len(partData)
		expectedSize := int(p.DataSize)
		fname := p.Filename

		if actualSize != expectedSize {
			issues = append(issues, fmt.Sprintf("%s: 大小 %d ≠ 期望 %d", fname, actualSize, expectedSize))
			allOk = false
			fmt.Printf("  ✗ %s: %d ≠ %d\n", fname, actualSize, expectedSize)
		} else {
			fmt.Printf("  ✓ %s: %d bytes (0x%08X ~ 0x%08X)\n",
				fname, actualSize, p.DataOffset, p.DataOffset+uint32(actualSize))
		}

		// SHA256 验证
		expectedHash, ok := knownHashes[fname]
		if ok {
			actualHash := sha256Hex(partData)
			if actualHash != expectedHash {
				issues = append(issues, fmt.Sprintf("%s: SHA256 不匹配", fname))
				allOk = false
				fmt.Printf("    ✗ SHA256: %s\n", actualHash)
				fmt.Printf("       期望:   %s\n", expectedHash)
			} else {
				fmt.Printf("    ✓ SHA256 匹配\n")
			}
		}
	}

	// 4. 分区不重叠检查
	fmt.Println("\n[4] 分区重叠检查")
	var ranges []rangeInfo
	for _, p := range gfhPartitions {
		ranges = append(ranges, rangeInfo{
			Name:  p.Name,
			Start: p.DataOffset,
			End:   p.DataOffset + p.DataSize,
		})
	}

	fat12Parts := findFat12Partitions(data)
	for _, fp := range fat12Parts {
		ranges = append(ranges, rangeInfo{
			Name:  fp.Name,
			Start: uint32(fp.Offset),
			End:   uint32(fp.Offset + fp.Size),
		})
	}

	// 截断超出固件的分区
	for i := range ranges {
		if ranges[i].End > uint32(fwSize) {
			ranges[i].End = uint32(fwSize)
		}
	}

	sort.Slice(ranges, func(i, j int) bool {
		return ranges[i].Start < ranges[j].Start
	})

	for i := 0; i < len(ranges)-1; i++ {
		r1 := ranges[i]
		r2 := ranges[i+1]
		if r1.End > r2.Start {
			// FAT12 User Drive 嵌套在 System Drive 内是正常的
			if strings.Contains(r1.Name, "fat12") && strings.Contains(r2.Name, "fat12") {
				fmt.Printf("  ✓ %-20s → %-20s (嵌套, 正常)\n", r1.Name, r2.Name)
				continue
			}
			issues = append(issues, fmt.Sprintf("重叠: %s (0x%08X~0x%08X) 与 %s (0x%08X~0x%08X)",
				r1.Name, r1.Start, r1.End, r2.Name, r2.Start, r2.End))
			allOk = false
			fmt.Printf("  ✗ 重叠: %s → %s\n", r1.Name, r2.Name)
		} else {
			gap := r2.Start - r1.End
			gapStr := fmt.Sprintf("%d B", gap)
			if gap >= 1024 {
				gapStr = fmt.Sprintf("%.0f KB", float64(gap)/1024)
			}
			fmt.Printf("  ✓ %-20s → %-20s 间隙 %8s\n", r1.Name, r2.Name, gapStr)
		}
	}

	// 5. FAT12 分区
	fmt.Printf("\n[5] FAT12 分区: 发现 %d 个\n", len(fat12Parts))
	for _, fp := range fat12Parts {
		fmt.Printf("  ✓ 0x%08X: %d 扇区, %.0f KB, OEM='%s'\n",
			fp.Offset, fp.Sectors, float64(fp.Size)/1024, fp.Oem)
	}

	// 6. 完整布局
	fmt.Println("\n[6] 完整固件布局")
	type layoutEntry struct {
		Name   string
		Start  uint32
		End    uint32
		Marker string
	}

	var layout []layoutEntry
	layout = append(layout, layoutEntry{
		Name:  "SF_BOOT 头部",
		Start: 0x00000000,
		End:   0x00000800,
	})

	for _, p := range gfhPartitions {
		layout = append(layout, layoutEntry{
			Name:   p.Desc,
			Start:  p.DataOffset,
			End:    p.DataOffset + p.DataSize,
			Marker: "← 数据",
		})
	}
	for _, fp := range fat12Parts {
		layout = append(layout, layoutEntry{
			Name:  fp.Desc,
			Start: uint32(fp.Offset),
			End:   uint32(fp.Offset + fp.Size),
		})
	}
	layout = append(layout, layoutEntry{
		Name:  "固件末尾",
		Start: uint32(fwSize),
		End:   uint32(fwSize),
	})

	sort.Slice(layout, func(i, j int) bool {
		return layout[i].Start < layout[j].Start
	})

	totalMapped := 0
	for _, l := range layout {
		sz := l.End - l.Start
		var szStr string
		switch {
		case sz >= 1024*1024:
			szStr = fmt.Sprintf("%.2f MB", float64(sz)/1024/1024)
		case sz >= 1024:
			szStr = fmt.Sprintf("%.0f KB", float64(sz)/1024)
		default:
			szStr = fmt.Sprintf("%d B", sz)
		}
		endStr := fmt.Sprintf("0x%08X", l.End)
		if int(l.End) > fwSize {
			endStr = "EOF"
		}
		totalMapped += int(sz)
		fmt.Printf("  %-30s 0x%08X ~ %s  %10s  %s\n",
			l.Name, l.Start, endStr, szStr, l.Marker)
	}

	// 7. 间隙汇总
	var layoutNoEnd []layoutEntry
	for _, l := range layout {
		if l.Start != l.End {
			layoutNoEnd = append(layoutNoEnd, l)
		}
	}

	totalGap := 0
	gapCount := 0
	for i := 0; i < len(layoutNoEnd)-1; i++ {
		e1 := layoutNoEnd[i].End
		s2 := layoutNoEnd[i+1].Start
		if e1 < s2 {
			totalGap += int(s2 - e1)
			gapCount++
		}
	}

	fmt.Printf("\n  数据区域合计: %.2f MB\n", float64(totalMapped)/1024/1024)
	fmt.Printf("  间隙合计:     %.2f MB (%d 处)\n", float64(totalGap)/1024/1024, gapCount)
	fmt.Printf("  固件总计:     %.2f MB\n", float64(fwSize)/1024/1024)

	return allOk, issues
}

// ============================================================
// 分区提取
// ============================================================

// extractPartitions 提取所有分区到输出目录
func extractPartitions(data []byte, outputDir string) (int, error) {
	fmt.Printf("\n提取分区到: %s\n", outputDir)
	fmt.Println(strings.Repeat("-", 40))

	count := 0
	for _, p := range gfhPartitions {
		end := p.DataOffset + p.DataSize
		if end > uint32(len(data)) {
			end = uint32(len(data))
		}
		partData := data[p.DataOffset:end]
		outPath := filepath.Join(outputDir, p.Filename)
		if err := writeFile(outPath, partData); err != nil {
			return count, fmt.Errorf("写入 %s 失败: %w", outPath, err)
		}
		fmt.Printf("  ✓ %-30s %10d bytes  %s\n", p.Filename, len(partData), p.Desc)
		count++
	}

	fat12Parts := findFat12Partitions(data)
	for _, fp := range fat12Parts {
		end := fp.Offset + fp.Size
		if end > len(data) {
			end = len(data)
		}
		imgData := data[fp.Offset:end]
		outPath := filepath.Join(outputDir, fp.Filename)
		if err := writeFile(outPath, imgData); err != nil {
			return count, fmt.Errorf("写入 %s 失败: %w", outPath, err)
		}
		fmt.Printf("  ✓ %-30s %10d bytes  %s\n", fp.Filename, len(imgData), fp.Desc)
		count++
	}

	return count, nil
}

// ============================================================
// 命令行入口
// ============================================================

func main() {
	outputDir := flag.String("o", "", "输出目录 (默认: <项目根>/extract_result/go/firmware_split/)")
	outputDirLong := flag.String("output", "", "输出目录 (默认: <项目根>/extract_result/go/firmware_split/)")
	verifyOnly := flag.Bool("verify", false, "仅运行一致性检查, 不提取文件")
	verifyCheck := flag.Bool("check", false, "同 --verify")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "MT6250 (MediaTek) 固件分割与一致性校验工具\n\n")
		fmt.Fprintf(os.Stderr, "用法:\n")
		fmt.Fprintf(os.Stderr, "  %s [flags] <firmware.bin>\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "标志:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\n示例:\n")
		fmt.Fprintf(os.Stderr, "  %s firmware.bin                  # 提取到 firmware.bin 所在目录的 partitions/\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s firmware.bin -o ./output      # 指定输出目录\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s firmware.bin --verify         # 仅验证, 不提取\n", os.Args[0])
	}

	flag.Parse()

	// 位置参数: 固件文件路径
	if flag.NArg() < 1 {
		fmt.Fprintf(os.Stderr, "错误: 请提供固件 .bin 文件路径\n\n")
		flag.Usage()
		os.Exit(1)
	}
	firmwarePath := flag.Arg(0)

	if _, err := os.Stat(firmwarePath); os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "错误: 文件不存在: %s\n", firmwarePath)
		os.Exit(1)
	}

	// 合并 -o 和 --output
	// 优先级: -output > -o > 默认(项目根/extract_result/go/firmware_split/)
	outDir := *outputDirLong
	if outDir == "" && *outputDir != "" {
		outDir = *outputDir
	}
	if outDir == "" {
		// 默认: 项目根目录下的 extract_result/go/firmware_split/
		projectRoot := findProjectRoot(firmwarePath)
		outDir = filepath.Join(projectRoot, "extract_result", "go", "firmware_split")
	}

	// 合并 --verify 和 --check
	verify := *verifyOnly || *verifyCheck

	fmt.Println("MT6250 固件分割工具")
	fmt.Printf("文件: %s\n", firmwarePath)

	data, err := readFile(firmwarePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: 读取固件失败: %v\n", err)
		os.Exit(1)
	}

	// 运行一致性检查
	allOk, issues := runConsistencyChecks(data)

	if !verify {
		count, err := extractPartitions(data, outDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\n✓ 提取完成, 共 %d 个文件\n", count)
	}

	if allOk {
		fmt.Println("\n✓ 一致性检查全部通过")
	} else {
		fmt.Printf("\n✗ 一致性检查发现 %d 个问题:\n", len(issues))
		for _, issue := range issues {
			fmt.Printf("  - %s\n", issue)
		}
		os.Exit(1)
	}
}

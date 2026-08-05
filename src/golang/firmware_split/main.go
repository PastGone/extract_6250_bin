package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ============================================================
// GFH 分区定义 — 仅含 GFH 起点和描述，数据偏移/大小从 GFH 头动态解析
// ============================================================
// GFH FILE_INFO 字段:
//   [0x04] 头部大小 (标准 FILE_INFO = 0x38 = 56)
//   [0x20] 分区总大小 (从 GFH 起点算起)
//   [0x28] 数据区偏移 (从 GFH 起点算起，即 GFH 头链总长)
//
// DataOffset = GfhOffset + FILE_INFO[0x28]
// DataSize   = FILE_INFO[0x20] - FILE_INFO[0x28]

type GfhPartition struct {
	Name      string
	GfhOffset uint32
	DataOffset uint32 // 运行时填充
	DataSize   uint32 // 运行时填充
	Filename  string
	Desc      string
}

// 固件中已知的 GFH 分区起点 (位置不随固件版本变化)
// 实际的 DataOffset / DataSize 从 GFH 头字段动态读取
var gfhPartitions = []GfhPartition{
	{Name: "bootloader",   GfhOffset: 0x00000800, Filename: "01_bootloader.bin",   Desc: "Bootloader (ARM 向量表 + 初始化代码)"},
	{Name: "maui_kernel",  GfhOffset: 0x00008000, Filename: "02_maui_kernel.bin",  Desc: "MAUI / Nucleus PLUS RTOS 内核"},
	{Name: "rom_filesystem", GfhOffset: 0x00020000, Filename: "03_rom_filesystem.bin", Desc: "ROM 文件系统 (图片/音频/字体/JAR)"},
	{Name: "extra_section",  GfhOffset: 0x008752B0, Filename: "04_extra_section.bin",  Desc: "扩展段 (LZMA段 + ALICE 压缩代码)"},
}

// GFH 魔数: "MMM\x01"
var gfhMagicFileInfo = []byte{0x4D, 0x4D, 0x4D, 0x01}

// Fat12Partition 扫描到的 FAT12 分区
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
// GFH 动态解析：用 GFH 头中 [0x20] 和 [0x28] 字段计算数据区起止
// ============================================================

// parseGfhFields 从指定 GFH 偏移解析出 DataOffset 和 DataSize
func parseGfhFields(data []byte, gfhOffset uint32) (dataOffset, dataSize uint32, ok bool) {
	dataLen := uint32(len(data))
	if gfhOffset+0x2C > dataLen {
		return 0, 0, false
	}
	// 验证魔数
	if string(data[gfhOffset:gfhOffset+4]) != string(gfhMagicFileInfo) {
		return 0, 0, false
	}
	// FILE_INFO[0x20] = 分区总大小 (从 GFH 起点算)
	partTotalSize := binary.LittleEndian.Uint32(data[gfhOffset+0x20:])
	// FILE_INFO[0x28] = 数据偏移 (GFH 头链总长)
	dataOff := binary.LittleEndian.Uint32(data[gfhOffset+0x28:])

	dataOffset = gfhOffset + dataOff
	dataSize = partTotalSize - dataOff

	// 裁剪到文件范围
	if dataOffset >= dataLen {
		return 0, 0, false
	}
	if dataOffset+dataSize > dataLen {
		dataSize = dataLen - dataOffset
	}
	return dataOffset, dataSize, true
}

// resolvePartitions 对每个已知分区调用 parseGfhFields 填充 DataOffset/DataSize
func resolvePartitions(data []byte) []GfhPartition {
	resolved := make([]GfhPartition, len(gfhPartitions))
	copy(resolved, gfhPartitions)
	for i := range resolved {
		doff, dsz, ok := parseGfhFields(data, resolved[i].GfhOffset)
		if ok {
			resolved[i].DataOffset = doff
			resolved[i].DataSize = dsz
		}
	}
	return resolved
}

// ============================================================
// 文件 I/O
// ============================================================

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

func writeFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// ============================================================
// FAT12 扫描 (不依赖硬编码哈希)
// ============================================================

func findFat12Partitions(data []byte) []Fat12Partition {
	var partitions []Fat12Partition
	dataLen := len(data)

	for pos := 0; pos < dataLen-512; pos++ {
		if data[pos] == 0xEB && data[pos+2] == 0x90 {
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
	}

	for i := range partitions {
		if i == 0 {
			partitions[i].Name = "fat12_system"
			partitions[i].Filename = fmt.Sprintf("0%d_fat12_system.img", i+5)
			partitions[i].Desc = "FAT12 系统盘 (NVRAM/Java配置)"
		} else {
			partitions[i].Name = "fat12_user"
			partitions[i].Filename = fmt.Sprintf("0%d_fat12_user.img", i+5)
			partitions[i].Desc = "FAT12 用户盘"
		}
	}
	return partitions
}

// ============================================================
// 一致性检查 (无硬编码哈希，纯结构校验)
// ============================================================

type rangeInfo struct {
	Name  string
	Start uint32
	End   uint32
}

func runConsistencyChecks(data []byte) ([]GfhPartition, bool) {
	fwSize := len(data)
	issues := 0

	fmt.Println(strings.Repeat("=", 60))
	fmt.Println("MT6250 固件分析")
	fmt.Println(strings.Repeat("=", 60))

	// 解析分区
	partitions := resolvePartitions(data)

	// 1. 固件大小
	fmt.Printf("\n固件大小: %d bytes = %.2f MB\n", fwSize, float64(fwSize)/1024/1024)

	// 2. GFH 头解析结果
	fmt.Println("\nGFH 分区解析:")
	fmt.Printf("  %-18s  %-10s  %-10s  %-10s  %s\n", "分区", "GFH偏移", "数据偏移", "数据大小", "GFH字段")
	fmt.Printf("  %-18s  %-10s  %-10s  %-10s  %s\n",
		strings.Repeat("-", 18), strings.Repeat("-", 10),
		strings.Repeat("-", 10), strings.Repeat("-", 10), strings.Repeat("-", 30))

	for _, p := range partitions {
		// 验证魔数
		gfhOK := "✓"
		if string(data[p.GfhOffset:p.GfhOffset+4]) != string(gfhMagicFileInfo) {
			gfhOK = "✗ 魔数无效"
			issues++
		}
		if p.DataSize == 0 {
			gfhOK = "✗ 解析失败"
			issues++
		}
		gfhSize := binary.LittleEndian.Uint32(data[p.GfhOffset+0x20:])
		gfhOff := binary.LittleEndian.Uint32(data[p.GfhOffset+0x28:])
		detail := fmt.Sprintf("[0x20]=0x%X [0x28]=0x%X", gfhSize, gfhOff)
		fmt.Printf("  %-18s  0x%08X  0x%08X  %10d  %s %s\n",
			p.Name, p.GfhOffset, p.DataOffset, p.DataSize, gfhOK, detail)
	}

	// 3. 分区重叠检查
	fmt.Println("\n分区重叠检查:")
	var ranges []rangeInfo
	for _, p := range partitions {
		if p.DataSize > 0 {
			ranges = append(ranges, rangeInfo{
				Name: p.Name, Start: p.DataOffset, End: p.DataOffset + p.DataSize,
			})
		}
	}
	fat12Parts := findFat12Partitions(data)
	for _, fp := range fat12Parts {
		ranges = append(ranges, rangeInfo{
			Name: fp.Name, Start: uint32(fp.Offset), End: uint32(fp.Offset + fp.Size),
		})
	}
	for i := range ranges {
		if ranges[i].End > uint32(fwSize) {
			ranges[i].End = uint32(fwSize)
		}
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].Start < ranges[j].Start })

	for i := 0; i < len(ranges)-1; i++ {
		r1, r2 := ranges[i], ranges[i+1]
		if r1.End > r2.Start {
			if strings.Contains(r1.Name, "fat12") && strings.Contains(r2.Name, "fat12") {
				fmt.Printf("  ✓ %-20s → %-20s (嵌套, 正常)\n", r1.Name, r2.Name)
				continue
			}
			fmt.Printf("  ✗ 重叠: %s → %s\n", r1.Name, r2.Name)
			issues++
		} else {
			gap := r2.Start - r1.End
			gapStr := fmt.Sprintf("%d B", gap)
			if gap >= 1024 {
				gapStr = fmt.Sprintf("%.0f KB", float64(gap)/1024)
			}
			fmt.Printf("  ✓ %-20s → %-20s 间隙 %8s\n", r1.Name, r2.Name, gapStr)
		}
	}

	// 4. FAT12 分区
	fmt.Printf("\nFAT12 分区: 扫描到 %d 个\n", len(fat12Parts))
	for _, fp := range fat12Parts {
		fmt.Printf("  ✓ 0x%08X: %d 扇区, %.0f KB, OEM='%s'\n",
			fp.Offset, fp.Sectors, float64(fp.Size)/1024, fp.Oem)
	}

	// 5. 完整布局
	fmt.Println("\n固件布局:")
	type layoutEntry struct {
		Name   string
		Start  uint32
		End    uint32
		Marker string
	}
	var layout []layoutEntry
	layout = append(layout, layoutEntry{Name: "SF_BOOT 头部", Start: 0x00000000, End: 0x00000800})
	for _, p := range partitions {
		if p.DataSize > 0 {
			layout = append(layout, layoutEntry{
				Name: p.Desc, Start: p.DataOffset, End: p.DataOffset + p.DataSize, Marker: "← 数据",
			})
		}
	}
	for _, fp := range fat12Parts {
		layout = append(layout, layoutEntry{
			Name: fp.Desc, Start: uint32(fp.Offset), End: uint32(fp.Offset + fp.Size),
		})
	}
	layout = append(layout, layoutEntry{Name: "固件末尾", Start: uint32(fwSize), End: uint32(fwSize)})

	sort.Slice(layout, func(i, j int) bool { return layout[i].Start < layout[j].Start })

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
		fmt.Printf("  %-30s 0x%08X ~ %s  %10s  %s\n", l.Name, l.Start, endStr, szStr, l.Marker)
	}

	totalGap := 0
	gapCount := 0
	var layoutNoEnd []layoutEntry
	for _, l := range layout {
		if l.Start != l.End {
			layoutNoEnd = append(layoutNoEnd, l)
		}
	}
	for i := 0; i < len(layoutNoEnd)-1; i++ {
		if layoutNoEnd[i].End < layoutNoEnd[i+1].Start {
			totalGap += int(layoutNoEnd[i+1].Start - layoutNoEnd[i].End)
			gapCount++
		}
	}
	fmt.Printf("\n  数据区域合计: %.2f MB\n", float64(totalMapped)/1024/1024)
	fmt.Printf("  间隙合计:     %.2f MB (%d 处)\n", float64(totalGap)/1024/1024, gapCount)
	fmt.Printf("  固件总计:     %.2f MB\n", float64(fwSize)/1024/1024)

	allOk := issues == 0
	return partitions, allOk
}

// ============================================================
// 分区提取
// ============================================================

func extractPartitions(data []byte, partitions []GfhPartition, outputDir string) (int, error) {
	fmt.Printf("\n提取分区到: %s\n", outputDir)
	fmt.Println(strings.Repeat("-", 40))

	count := 0
	for _, p := range partitions {
		if p.DataSize == 0 {
			fmt.Printf("  ⚠ 跳过 %s: GFH 解析失败\n", p.Name)
			continue
		}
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
// main
// ============================================================

func main() {
	outputDir := flag.String("o", "", "输出目录")
	outputDirLong := flag.String("output", "", "输出目录")
	verifyOnly := flag.Bool("verify", false, "仅检查, 不提取")
	verifyCheck := flag.Bool("check", false, "同 --verify")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "MT6250 固件分割工具 — 从 GFH 头动态解析分区\n\n")
		fmt.Fprintf(os.Stderr, "用法: %s [flags] <firmware.bin>\n\n", os.Args[0])
		flag.PrintDefaults()
	}

	flag.Parse()
	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(1)
	}
	firmwarePath := flag.Arg(0)

	if _, err := os.Stat(firmwarePath); os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "错误: 文件不存在: %s\n", firmwarePath)
		os.Exit(1)
	}

	outDir := *outputDirLong
	if outDir == "" && *outputDir != "" {
		outDir = *outputDir
	}
	if outDir == "" {
		projectRoot := findProjectRoot(firmwarePath)
		outDir = filepath.Join(projectRoot, "extract_result", "go", "firmware_split")
	}

	verify := *verifyOnly || *verifyCheck

	fmt.Printf("MT6250 固件分割工具\n文件: %s\n", firmwarePath)

	data, err := os.ReadFile(firmwarePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: 读取固件失败: %v\n", err)
		os.Exit(1)
	}

	partitions, allOk := runConsistencyChecks(data)

	if !verify {
		count, err := extractPartitions(data, partitions, outDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\n✓ 提取完成, 共 %d 个文件\n", count)
	}

	if allOk {
		fmt.Println("\n✓ 检查通过")
	} else {
		fmt.Println("\n⚠ 检查发现问题, 但提取仍可进行")
	}
}

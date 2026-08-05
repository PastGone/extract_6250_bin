package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// GFH 魔术字映射
var gfhMagics = map[string]string{
	"\x4D\x4D\x4D\x01": "FILE_INFO",
	"\x4D\x4D\x4D\x02": "GFH_INFO",
	"\x4D\x4D\x4D\x03": "GFH_EXT",
	"\x4D\x4D\x4D\x05": "EMI_INFO",
}

// 分区入口描述
type partitionEntry struct {
	GFHOffset  uint32
	DataOffset uint32
	DataSize   uint32
	Desc       string
}

// 已知分区入口映射
var partitionEntries = map[string]partitionEntry{
	"bootloader": {
		GFHOffset:  0x00000800,
		DataOffset: 0x0000098C,
		DataSize:   8544,
		Desc:       "Bootloader (ARM 向量表 + 初始化代码)",
	},
	"maui_kernel": {
		GFHOffset:  0x00008000,
		DataOffset: 0x00008060,
		DataSize:   25216,
		Desc:       "MAUI / Nucleus PLUS RTOS 内核",
	},
	"rom_fs": {
		GFHOffset:  0x00020000,
		DataOffset: 0x00020300,
		DataSize:   8736432,
		Desc:       "ROM 文件系统",
	},
	"extra": {
		GFHOffset:  0x008752B0,
		DataOffset: 0x008752E8,
		DataSize:   5650248,
		Desc:       "Extra Section",
	},
}

// GFH 头部条目
type gfhHeader struct {
	Type       string
	Offset     int
	Magic      string
	Size       int
	PartSize   uint32
	Identifier string
	Field24    uint32
	Field28    uint32
	Field8     uint32
	Field12    uint32
	ExtMarker  string
}

// 提取结果描述
type extractResult struct {
	Filename string
	Size     int
	Type     string
	Desc     string
}

// parseGFHChain 解析 GFH 头部链
// GFH 头链总长度由第一个 FILE_INFO 头中 [0x28] 字段决定
// (该字段指向数据区起始偏移，即 GFH 头链的结束位置)
func parseGFHChain(data []byte, startOffset int) []gfhHeader {
	var chain []gfhHeader

	// 读取 GFH 头链实际结束位置: FILE_INFO[0x28] = 数据区相对 GFH 起始的偏移
	dataLen := len(data)
	if startOffset+0x2C > dataLen {
		return chain
	}
	gfhDataOffset := binary.LittleEndian.Uint32(data[startOffset+0x28:])
	chainEnd := startOffset + int(gfhDataOffset)
	if chainEnd > dataLen {
		chainEnd = dataLen
	}

	pos := startOffset

	for pos < chainEnd-4 {
		magic := string(data[pos : pos+4])

		// 检查是否为 GFH 魔术字
		if magic[:3] != "MMM" {
			break
		}

		remaining := chainEnd - pos // 该头在头链内最多可用的字节数

		gfhType, ok := gfhMagics[magic]
		if !ok {
			gfhType = fmt.Sprintf("UNKNOWN(0x%02X)", data[pos+3])
		}

		entry := gfhHeader{
			Type:   gfhType,
			Offset: pos,
			Magic:  fmt.Sprintf("%x", []byte(magic)),
		}

		switch magic {
		case "\x4D\x4D\x4D\x01": // FILE_INFO
			// [+4] 作为 uint16 表示到下一个 GFH 头的距离
			// 标准 FILE_INFO = 0x38 = 56 字节
			// 非标准 FILE_INFO (如固件名扩展头) 可能为其他值
			declared := 56
			if pos+6 <= dataLen {
				ds := int(binary.LittleEndian.Uint16(data[pos+4:]))
				if ds >= 8 && ds <= remaining {
					declared = ds
				}
			}
			readSize := declared
			if readSize > remaining {
				readSize = remaining
			}
			entry.Size = readSize
			// part_size 位于偏移 0x20，仅在 readSize 足够大时读取
			if readSize > 0x20 && pos+0x24 <= dataLen {
				entry.PartSize = binary.LittleEndian.Uint32(data[pos+0x20:])
			}
			if readSize > 0x1C && pos+0x20 <= dataLen {
				entry.Field24 = binary.LittleEndian.Uint32(data[pos+0x18:])
				entry.Field28 = binary.LittleEndian.Uint32(data[pos+0x1C:])
			}
			// 标识符位于偏移 8~19，仅在 readSize >= 20 时读取
			if readSize >= 20 && pos+20 <= dataLen {
				idBytes := data[pos+8 : pos+20]
				entry.Identifier = strings.TrimRight(string(idBytes), "\x00")
			}
			chain = append(chain, entry)
			pos += readSize

		case "\x4D\x4D\x4D\x03": // GFH_EXT
			// [+4] uint16 = 到下一个头的距离
			if pos+12 <= dataLen {
				entry.Field8 = binary.LittleEndian.Uint32(data[pos+8:])
				entry.Field12 = binary.LittleEndian.Uint32(data[pos+12:])
			}
			if pos+6 <= dataLen {
				declared := int(binary.LittleEndian.Uint16(data[pos+4:]))
				if declared >= 8 && declared <= remaining {
					entry.Size = declared
				} else {
					entry.Size = remaining
				}
			} else {
				entry.Size = remaining
			}
			chain = append(chain, entry)
			pos += entry.Size

		case "\x4D\x4D\x4D\x05": // EMI_INFO
			// [+4] uint16 = 到下一个头的距离
			if pos+12 <= dataLen {
				entry.ExtMarker = fmt.Sprintf("%x", data[pos+8:pos+12])
			}
			if pos+6 <= dataLen {
				declared := int(binary.LittleEndian.Uint16(data[pos+4:]))
				if declared >= 8 && declared <= remaining {
					entry.Size = declared
				} else {
					entry.Size = remaining
				}
			} else {
				entry.Size = remaining
			}
			chain = append(chain, entry)
			pos += entry.Size

		case "\x4D\x4D\x4D\x02": // GFH_INFO
			// [+4] uint16 = 到下一个头的距离
			if pos+6 <= dataLen {
				declared := int(binary.LittleEndian.Uint16(data[pos+4:]))
				if declared >= 8 && declared <= remaining {
					entry.Size = declared
				} else {
					entry.Size = remaining
				}
			} else {
				entry.Size = remaining
			}
			chain = append(chain, entry)
			pos += entry.Size

		default:
			entry.Size = remaining
			chain = append(chain, entry)
			pos += remaining
		}
	}

	return chain
}

// extractGFHSubParts 提取指定分区的 GFH 子结构和实际数据
func extractGFHSubParts(data []byte, partName, outputDir string) []extractResult {
	info, ok := partitionEntries[partName]
	if !ok {
		return nil
	}

	chain := parseGFHChain(data, int(info.GFHOffset))
	var extracted []extractResult

	// 提取 GFH 头部链
	for i, gfh := range chain {
		gfhData := data[gfh.Offset : gfh.Offset+gfh.Size]
		fname := fmt.Sprintf("%s_gfh_%02d_%s.bin", partName, i, gfh.Type)
		outPath := filepath.Join(outputDir, fname)

		if err := os.WriteFile(outPath, gfhData, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "写入 %s 失败: %v\n", outPath, err)
			continue
		}

		extracted = append(extracted, extractResult{
			Filename: fname,
			Size:     gfh.Size,
			Type:     gfh.Type,
			Desc:     fmt.Sprintf("GFH 头部 #%d (%s)", i, gfh.Type),
		})
	}

	// 提取实际数据
	dataStart := int(info.DataOffset)
	dataSize := int(info.DataSize)
	if dataStart+dataSize > len(data) {
		dataSize = len(data) - dataStart
	}
	dataContent := data[dataStart : dataStart+dataSize]

	fname := fmt.Sprintf("%s_code.bin", partName)
	outPath := filepath.Join(outputDir, fname)
	if err := os.WriteFile(outPath, dataContent, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "写入 %s 失败: %v\n", outPath, err)
	} else {
		extracted = append(extracted, extractResult{
			Filename: fname,
			Size:     len(dataContent),
			Type:     "CODE",
			Desc:     info.Desc,
		})
	}

	return extracted
}

// printGFHChain 打印 GFH 头部链的详细信息
func printGFHChain(data []byte, partName string, startOffset int) {
	chain := parseGFHChain(data, startOffset)

	fmt.Printf("\n  [%s] GFH 头部链 (%d 个头部):\n", partName, len(chain))
	fmt.Printf("  %-10s  %-20s  %-10s  %s\n", "偏移", "类型", "大小", "详情")
	fmt.Printf("  %-10s  %-20s  %-10s  %s\n",
		strings.Repeat("-", 10),
		strings.Repeat("-", 20),
		strings.Repeat("-", 10),
		strings.Repeat("-", 40))

	for _, gfh := range chain {
		detail := ""
		if gfh.Identifier != "" {
			detail = fmt.Sprintf("id='%s'", gfh.Identifier)
		}
		if gfh.PartSize != 0 {
			detail += fmt.Sprintf(", part_size=%d", gfh.PartSize)
		}
		if gfh.Field8 != 0 {
			detail += fmt.Sprintf(", field_8=%d", gfh.Field8)
		}
		if gfh.Field12 != 0 {
			detail += fmt.Sprintf(", field_12=%d", gfh.Field12)
		}
		if gfh.ExtMarker != "" {
			detail += fmt.Sprintf(", ext=%s", gfh.ExtMarker)
		}

		fmt.Printf("  0x%08X  %-20s  %10d  %s\n",
			gfh.Offset, gfh.Type, gfh.Size, detail)
	}

	// 打印数据区信息
	info, ok := partitionEntries[partName]
	if ok {
		dataStart := int(info.DataOffset)
		dataSize := int(info.DataSize)
		fmt.Printf("\n  实际数据: 0x%08X ~ 0x%08X (%d bytes)\n",
			dataStart, dataStart+dataSize, dataSize)

		// 检查数据区前面是否有空隙
		var lastGFHEnd int
		if len(chain) > 0 {
			for _, g := range chain {
				end := g.Offset + g.Size
				if end > lastGFHEnd {
					lastGFHEnd = end
				}
			}
		} else {
			lastGFHEnd = startOffset
		}
		if dataStart > lastGFHEnd {
			gap := dataStart - lastGFHEnd
			fmt.Printf("  头部链尾部间隙: %d bytes (0x%X)\n", gap, gap)
		}
	}
}

// findProjectRoot 从输入文件目录向上遍历，找到包含 extract_result/go/ 的项目根目录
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

// main 命令行入口
func main() {
	outputDir := flag.String("output", "", "输出目录 (默认: <项目根>/extract_result/go/gfh_sub_partition/)")
	all := flag.Bool("all", false, "提取所有分区 (默认只提取 bootloader + MAUI)")
	infoOnly := flag.Bool("info", false, "仅显示 GFH 链信息, 不提取")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "用法: %s [选项] <固件.bin 文件>\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "GFH 子分区提取工具 - 解析 MT6250 固件中 GFH 头部链\n\n")
		fmt.Fprintf(os.Stderr, "选项:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\n示例:\n")
		fmt.Fprintf(os.Stderr, "  %s firmware.bin\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s firmware.bin --all\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s firmware.bin -o ./sub_parts\n", os.Args[0])
	}

	flag.Parse()

	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(1)
	}

	inputFile := flag.Arg(0)
	data, err := os.ReadFile(inputFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "读取文件失败: %v\n", err)
		os.Exit(1)
	}

	// 默认输出目录: 项目根目录下的 extract_result/go/gfh_sub_partition/
	outDir := *outputDir
	if outDir == "" {
		projectRoot := findProjectRoot(inputFile)
		outDir = filepath.Join(projectRoot, "extract_result", "go", "gfh_sub_partition")
	}

	fmt.Printf("输入文件: %s\n", inputFile)
	fmt.Printf("文件大小: %d bytes (%.2f MB)\n", len(data), float64(len(data))/1024/1024)

	fmt.Println("\nGFH 分区子结构分析:")
	fmt.Println(strings.Repeat("=", 70))

	// 分析 bootloader
	printGFHChain(data, "bootloader", 0x800)

	// 分析 MAUI
	printGFHChain(data, "maui_kernel", 0x8000)

	if *all {
		printGFHChain(data, "rom_fs", 0x20000)
		printGFHChain(data, "extra", 0x8752B0)
	}

	if *infoOnly {
		return
	}

	// 提取子分区
	fmt.Printf("\n提取子分区到: %s\n", outDir)
	fmt.Println(strings.Repeat("-", 40))

	partsToExtract := []string{"bootloader", "maui_kernel"}
	if *all {
		partsToExtract = append(partsToExtract, "rom_fs", "extra")
	}

	total := 0
	for _, part := range partsToExtract {
		partDir := filepath.Join(outDir, part)
		if err := os.MkdirAll(partDir, 0755); err != nil {
			fmt.Fprintf(os.Stderr, "创建目录 %s 失败: %v\n", partDir, err)
			continue
		}

		extracted := extractGFHSubParts(data, part, partDir)
		for _, e := range extracted {
			fmt.Printf("  ✓ %s/%-35s %10d bytes  %s\n",
				part, e.Filename, e.Size, e.Desc)
			total++
		}
	}

	fmt.Printf("\n✓ 提取完成, 共 %d 个文件\n", total)
}

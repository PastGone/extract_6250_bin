package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// 资源类型魔数定义
type MagicPattern struct {
	Type     string
	Magic    []byte
	Ext      string
	Desc     string
	MinSize  int
	Validate func(data []byte, offset int) bool // 可选的验证器
}

var magicPatterns = []MagicPattern{
	{
		Type:    "bmp",
		Magic:   []byte{0x42, 0x4D}, // "BM"
		Ext:     ".bmp",
		Desc:    "Windows Bitmap",
		MinSize: 54,
	},
	{
		Type:    "gif",
		Magic:   []byte{0x47, 0x49, 0x46, 0x38}, // "GIF8"
		Ext:     ".gif",
		Desc:    "GIF 动画",
		MinSize: 13,
	},
	{
		Type:    "jpg",
		Magic:   []byte{0xFF, 0xD8, 0xFF},
		Ext:     ".jpg",
		Desc:    "JPEG 图片",
		MinSize: 100,
	},
	{
		Type:    "png",
		Magic:   []byte{0x89, 0x50, 0x4E, 0x47}, // "\x89PNG"
		Ext:     ".png",
		Desc:    "PNG 图标",
		MinSize: 67,
	},
	{
		Type:    "wav",
		Magic:   []byte{0x52, 0x49, 0x46, 0x46}, // "RIFF"
		Ext:     ".wav",
		Desc:    "WAV 音频",
		MinSize: 44,
		Validate: func(data []byte, offset int) bool {
			if offset+12 > len(data) {
				return false
			}
			return bytes.Equal(data[offset+8:offset+12], []byte{0x57, 0x41, 0x56, 0x45}) // "WAVE"
		},
	},
	{
		Type:    "midi",
		Magic:   []byte{0x4D, 0x54, 0x68, 0x64}, // "MThd"
		Ext:     ".mid",
		Desc:    "MIDI 铃声",
		MinSize: 14,
	},
	{
		Type:    "jar",
		Magic:   []byte{0x50, 0x4B, 0x03, 0x04}, // "PK\x03\x04"
		Ext:     ".jar",
		Desc:    "Java 应用 (JAR/ZIP)",
		MinSize: 30,
	},
	{
		Type:    "amr",
		Magic:   []byte{0x23, 0x21, 0x41, 0x4D, 0x52}, // "#!AMR"
		Ext:     ".amr",
		Desc:    "AMR 音频",
		MinSize: 6,
	},
	{
		Type:    "mp3",
		Magic:   []byte{0xFF, 0xFB},
		Ext:     ".mp3",
		Desc:    "MP3 音频",
		MinSize: 100,
	},
	{
		Type:    "imelody",
		Magic:   []byte{0x42, 0x45, 0x47, 0x49, 0x4E, 0x3A, 0x49, 0x4D, 0x45, 0x4C, 0x4F, 0x44, 0x59}, // "BEGIN:IMELODY"
		Ext:     ".imy",
		Desc:    "iMelody 铃声",
		MinSize: 20,
	},
}

// Resource 描述一个找到的资源候选
type Resource struct {
	Offset int
	Type   string
	Ext    string
	Desc   string
}

// ExtractedResource 描述一个已提取的资源
type ExtractedResource struct {
	Resource
	Filename string
	Size     int
	Path     string
}

// findAllResources 扫描数据，找到所有资源文件的起始位置和类型
// 返回按偏移排序的资源列表
func findAllResources(data []byte) []Resource {
	var candidates []Resource

	for _, pattern := range magicPatterns {
		magic := pattern.Magic
		pos := 0
		for {
			idx := bytes.Index(data[pos:], magic)
			if idx == -1 {
				break
			}
			absIdx := pos + idx

			// 验证器检查
			if pattern.Validate != nil && !pattern.Validate(data, absIdx) {
				pos = absIdx + 1
				continue
			}

			candidates = append(candidates, Resource{
				Offset: absIdx,
				Type:   pattern.Type,
				Ext:    pattern.Ext,
				Desc:   pattern.Desc,
			})
			pos = absIdx + 1
		}
	}

	// 按偏移排序
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].Offset < candidates[j].Offset
	})

	// 去重：同一偏移只保留一个（取最先匹配的）
	seen := make(map[int]bool)
	resources := make([]Resource, 0, len(candidates))
	for _, c := range candidates {
		if !seen[c.Offset] {
			seen[c.Offset] = true
			resources = append(resources, c)
		}
	}

	return resources
}

// estimateResourceSize 估算资源文件的大小
// 策略：
//  1. 如果是 JAR/ZIP：读取 ZIP 中央目录获取精确大小
//  2. 如果是 BMP：读取 BMP 头部获取精确大小
//  3. 如果是 WAV：读取 RIFF 头部获取精确大小
//  4. 如果是 GIF：搜索 GIF 结束标记
//  5. 如果是 PNG：搜索 PNG IEND 结束标记
//  6. 其他：使用下一个资源位置作为边界
func estimateResourceSize(data []byte, offset int, resType string, nextOffset int) int {
	if offset >= len(data) {
		return 0
	}

	switch resType {
	case "jar":
		// ZIP 文件：从中央目录记录获取精确大小
		// 搜索 EOCD (End of Central Directory): PK\x05\x06
		searchLimit := offset + 10*1024*1024
		if searchLimit > len(data) {
			searchLimit = len(data)
		}
		searchRange := data[offset:searchLimit]
		eocdRel := bytes.LastIndex(searchRange, []byte{0x50, 0x4B, 0x05, 0x06})
		if eocdRel != -1 {
			eocd := offset + eocdRel
			if eocd+22 <= len(data) {
				// EOCD offset 12: central directory size (4 bytes)
				// EOCD offset 16: central directory offset (4 bytes)
				cdSize := binary.LittleEndian.Uint32(data[eocd+12 : eocd+16])
				cdOffset := binary.LittleEndian.Uint32(data[eocd+16 : eocd+20])
				// EOCD offset 20: comment length (2 bytes)
				commentLen := binary.LittleEndian.Uint16(data[eocd+20 : eocd+22])
				eocdSize := 22 + int(commentLen)
				totalSize := int(cdOffset) + int(cdSize) + eocdSize - offset
				if totalSize > 0 {
					return totalSize
				}
			}
		}

	case "bmp":
		if offset+6 <= len(data) {
			bmpSize := binary.LittleEndian.Uint32(data[offset+2 : offset+6])
			return int(bmpSize)
		}

	case "wav":
		if offset+8 <= len(data) {
			riffSize := binary.LittleEndian.Uint32(data[offset+4 : offset+8])
			return int(riffSize) + 8
		}

	case "gif":
		// GIF 结束标记: 0x00 0x3B
		end := bytes.Index(data[offset+10:], []byte{0x00, 0x3B})
		if end != -1 {
			return end + 10 + 2
		}

	case "png":
		// PNG 结束标记: IEND chunk (12 bytes)
		// IEND chunk 结构: 4字节长度 + "IEND" + 4字节CRC
		pngEnd := bytes.Index(data[offset+8:], []byte{0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82})
		if pngEnd != -1 {
			return pngEnd + 8 + 12
		}
	}

	// 回退：使用下一个资源偏移
	if nextOffset > offset {
		return nextOffset - offset
	}

	// 最后回退：使用魔数类型的最小大小
	for _, p := range magicPatterns {
		if p.Type == resType {
			remain := len(data) - offset
			if remain < p.MinSize {
				return remain
			}
			return p.MinSize
		}
	}

	return 0
}

// extractResources 提取所有资源文件到输出目录
func extractResources(data []byte, outputDir string) []ExtractedResource {
	resources := findAllResources(data)
	fmt.Printf("发现 %d 个资源候选\n", len(resources))

	// 创建输出目录
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "创建输出目录失败: %v\n", err)
		return nil
	}

	// 按类型创建子目录
	typeDirs := make(map[string]string)
	for _, p := range magicPatterns {
		dirName := strings.TrimPrefix(p.Ext, ".")
		d := filepath.Join(outputDir, dirName)
		if err := os.MkdirAll(d, 0755); err != nil {
			fmt.Fprintf(os.Stderr, "创建类型目录失败 %s: %v\n", dirName, err)
		}
		typeDirs[p.Ext] = d
	}

	var extracted []ExtractedResource
	skipped := 0
	typeCounts := make(map[string]int)

	for i, res := range resources {
		// 查找下一个资源位置（至少 10 字节间距）
		nextOff := -1
		for j := i + 1; j < len(resources); j++ {
			if resources[j].Offset > res.Offset+10 {
				nextOff = resources[j].Offset
				break
			}
		}

		size := estimateResourceSize(data, res.Offset, res.Type, nextOff)

		// 获取该类型的最小大小
		minSize := 0
		for _, p := range magicPatterns {
			if p.Type == res.Type {
				minSize = p.MinSize
				break
			}
		}

		// 合理性检查
		if size < minSize {
			skipped++
			continue
		}

		if res.Offset+size > len(data) {
			size = len(data) - res.Offset
		}

		if size > 50*1024*1024 { // 拒绝超过 50MB 的单文件
			skipped++
			continue
		}

		// 提取
		ext := res.Ext
		count := typeCounts[ext]
		fname := fmt.Sprintf("%s_%04d%s", res.Type, count, ext)
		outPath := filepath.Join(typeDirs[ext], fname)

		fileData := data[res.Offset : res.Offset+size]
		if err := os.WriteFile(outPath, fileData, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "写入文件失败 %s: %v\n", outPath, err)
			skipped++
			continue
		}

		typeCounts[ext] = count + 1
		extracted = append(extracted, ExtractedResource{
			Resource: res,
			Filename: fname,
			Size:     size,
			Path:     outPath,
		})
	}

	fmt.Printf("\n提取结果:\n")
	fmt.Printf("  成功: %d 个文件\n", len(extracted))
	fmt.Printf("  跳过: %d 个 (太小/太大)\n", skipped)

	// 按类型统计
	fmt.Printf("\n按类型统计:\n")
	var exts []string
	for ext := range typeCounts {
		exts = append(exts, ext)
	}
	sort.Strings(exts)
	for _, ext := range exts {
		count := typeCounts[ext]
		desc := "?"
		for _, p := range magicPatterns {
			if p.Ext == ext {
				desc = p.Desc
				break
			}
		}
		totalSize := 0
		for _, r := range extracted {
			if r.Ext == ext {
				totalSize += r.Size
			}
		}
		fmt.Printf("  %-6s (%-25s): %4d 个, %8.0f KB\n", ext, desc, count, float64(totalSize)/1024.0)
	}

	return extracted
}

// verifyExtraction 验证提取的文件完整性
func verifyExtraction(extracted []ExtractedResource) bool {
	fmt.Printf("\n验证提取文件...\n")
	allOK := true

	for _, res := range extracted {
		info, err := os.Stat(res.Path)
		if err != nil {
			fmt.Printf("  ✗ %s: 文件不存在\n", res.Filename)
			allOK = false
			continue
		}
		if info.Size() != int64(res.Size) {
			fmt.Printf("  ✗ %s: 大小 %d ≠ %d\n", res.Filename, info.Size(), res.Size)
			allOK = false
			continue
		}
	}

	if allOK {
		fmt.Printf("  ✓ 全部 %d 个文件验证通过\n", len(extracted))
	}
	return allOK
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

func main() {
	// 命令行参数
	outputDir := flag.String("o", "", "输出目录 (默认: <项目根>/extract_result/go/rom_resource_extract/)")
	flag.StringVar(outputDir, "output", "", "输出目录 (默认: <项目根>/extract_result/go/rom_resource_extract/)")
	romOffset := flag.String("rom-offset", "", "ROM 文件系统在固件中的偏移 (如 0x20038)")
	scanOnly := flag.Bool("scan-only", false, "仅扫描，不提取")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "用法: %s <rom_filesystem.bin> [选项]\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "ROM 文件系统资源提取工具 - 从 MT6250 固件的 ROM 文件系统分区中提取所有嵌入资源文件。\n\n")
		fmt.Fprintf(os.Stderr, "参数:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\n示例:\n")
		fmt.Fprintf(os.Stderr, "  %s rom_filesystem.bin\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s rom_filesystem.bin -o ./resources\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s firmware.bin --rom-offset 0x20038\n", os.Args[0])
	}

	flag.Parse()

	// 位置参数：输入文件
	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(1)
	}
	inputFile := flag.Arg(0)

	// 读取输入文件
	data, err := os.ReadFile(inputFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "读取文件失败: %v\n", err)
		os.Exit(1)
	}

	// 默认输出目录: 项目根目录下的 extract_result/go/rom_resource_extract/
	outDir := *outputDir
	if outDir == "" {
		projectRoot := findProjectRoot(inputFile)
		outDir = filepath.Join(projectRoot, "extract_result", "go", "rom_resource_extract")
	}

	fmt.Printf("输入文件: %s\n", inputFile)
	fmt.Printf("文件大小: %d bytes (%.2f MB)\n", len(data), float64(len(data))/1024.0/1024.0)

	// 如果指定了偏移，截取
	if *romOffset != "" {
		var offset int64
		var err error
		cleanOffset := *romOffset
		if strings.HasPrefix(cleanOffset, "0x") || strings.HasPrefix(cleanOffset, "0X") {
			offset, err = strconv.ParseInt(cleanOffset[2:], 16, 64)
		} else {
			offset, err = strconv.ParseInt(cleanOffset, 10, 64)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "无效的偏移值: %v\n", err)
			os.Exit(1)
		}
		if offset > int64(len(data)) {
			fmt.Fprintf(os.Stderr, "偏移超出文件大小\n")
			os.Exit(1)
		}
		data = data[offset:]
		fmt.Printf("ROM 偏移:  0x%08X\n", offset)
	}

	if *scanOnly {
		resources := findAllResources(data)
		fmt.Printf("\n发现 %d 个资源候选\n", len(resources))
		limit := 30
		if len(resources) < limit {
			limit = len(resources)
		}
		for _, res := range resources[:limit] {
			fmt.Printf("  0x%08X  %-6s  %s\n", res.Offset, res.Type, res.Desc)
		}
		if len(resources) > limit {
			fmt.Printf("  ... 还有 %d 个\n", len(resources)-limit)
		}
		return
	}

	extracted := extractResources(data, outDir)
	verifyExtraction(extracted)

	fmt.Printf("\n✓ 提取完成! 文件保存在: %s\n", outDir)
}

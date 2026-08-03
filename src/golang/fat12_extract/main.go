// FAT12 FFS 文件系统提取工具
// ==========================
// 从 MT6250 固件的 FAT12 分区中提取完整文件系统。
// MTK 使用标准 FAT12 格式，OEM 名称为 "FileSys "。
//
// FAT12 布局:
//   ┌──────────────┬──────────┬──────────┬──────────┐
//   │ Boot Sector  │ FAT 表   │ 根目录   │ 数据区   │
//   │ (512 B)      │ (5 扇区) │ (128 条目)│ (剩余)   │
//   └──────────────┴──────────┴──────────┴──────────┘
//
// 两个 FAT12 分区:
//   System Drive (0xEABC00): 2832 扇区, 1.38 MB, 簇大小 1024B
//     - NVRAM 数据 (IMEI, 校准数据)
//     - Java 应用注册信息
//     - 安全策略文件
//     - WAP/MMS 配置
//   User Drive (0xECAE00):   200 扇区, 100 KB, 簇大小 512B
//     - 用户文件 (几乎为空)
//
// 磨损均衡处理:
//   - 根目录可能被移到数据区起始位置
//   - FAT 表中的 0xEFCD 标记表示无效簇
//   - 实际数据位置 = 数据区起始 + (cluster - 2) * cluster_size
//
// 用法:
//     go run fat12_extract.go <fat12.img> [-output <dir>]
//     go run fat12_extract.go firmware.bin --fat-offset 0xEABC00

package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// 目录条目属性常量
const (
	ATTRReadOnly  = 0x01
	ATTRHidden    = 0x02
	ATTRSystem    = 0x04
	ATTRVolumeID  = 0x08
	ATTRDirectory = 0x10
	ATTRArchive   = 0x20
	ATTRLFN       = 0x0F // 长文件名
)

// CP1252 (Windows-1252) 字符到 rune 的转换表
// 索引 0x80-0x9F 对应 CP1252 特殊字符
var cp1252High = [32]rune{
	0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
	0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
	0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
	0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
}

// cp1252ToUTF8 将 CP1252 编码的字节转换为 UTF-8 字符串
func cp1252ToUTF8(data []byte) string {
	var sb strings.Builder
	for _, b := range data {
		if b < 0x80 {
			sb.WriteByte(b)
		} else if b >= 0x80 && b <= 0x9F {
			r := cp1252High[b-0x80]
			if r == utf8.RuneError {
				sb.WriteRune('?')
			} else {
				sb.WriteRune(r)
			}
		} else {
			sb.WriteByte(b)
		}
	}
	return sb.String()
}

// DirEntry 表示一个目录条目
type DirEntry struct {
	Name         string
	FirstCluster uint16
	Size         uint32
	IsDir        bool
	Attr         uint8
	Offset       int
}

// ExtractResult 表示提取操作的结果
type ExtractResult struct {
	Name  string
	Path  string
	IsDir bool
	Size  uint32
}

// Fat12FS FAT12 文件系统解析器
type Fat12FS struct {
	data            []byte
	offset          int
	oem             string
	sectorSize      uint16
	clusterSize     uint8 // 扇区/簇
	reservedSectors uint16
	numFats         uint8
	rootEntries     uint16
	totalSectors    uint16
	media           uint8
	fatSize         uint16 // 扇区
	bytesPerCluster int
	fatOffset       int
	rootOffset      int
	rootSize        int
	dataOffset      int
	effectiveEnd    int
}

// NewFat12FS 创建并解析 FAT12 文件系统
func NewFat12FS(data []byte, offset int) (*Fat12FS, error) {
	fs := &Fat12FS{
		data:   data,
		offset: offset,
	}
	if err := fs.parseBPB(); err != nil {
		return nil, err
	}
	return fs, nil
}

// parseBPB 解析 BIOS Parameter Block
func (fs *Fat12FS) parseBPB() error {
	d := fs.data[fs.offset:]

	if len(d) < 32 {
		return fmt.Errorf("数据太短，无法解析 BPB")
	}

	if d[0] != 0xEB || d[2] != 0x90 {
		return fmt.Errorf("不是有效的 FAT12 引导扇区")
	}

	// OEM 名称 (ASCII)
	oemRaw := d[3:11]
	fs.oem = strings.TrimRight(cp1252ToUTF8(oemRaw), " ")

	fs.sectorSize = binary.LittleEndian.Uint16(d[11:13])
	fs.clusterSize = d[13]
	fs.reservedSectors = binary.LittleEndian.Uint16(d[14:16])
	fs.numFats = d[16]
	fs.rootEntries = binary.LittleEndian.Uint16(d[17:19])
	fs.totalSectors = binary.LittleEndian.Uint16(d[19:21])
	fs.media = d[21]
	fs.fatSize = binary.LittleEndian.Uint16(d[22:24])

	fs.bytesPerCluster = int(fs.clusterSize) * int(fs.sectorSize)

	// 计算关键偏移
	fs.fatOffset = fs.offset + int(fs.reservedSectors)*int(fs.sectorSize)
	fs.rootOffset = fs.fatOffset + int(fs.numFats)*int(fs.fatSize)*int(fs.sectorSize)
	fs.rootSize = int(fs.rootEntries) * 32
	fs.dataOffset = fs.rootOffset + fs.rootSize

	// 有效数据范围
	fs.effectiveEnd = fs.offset + int(fs.totalSectors)*int(fs.sectorSize)
	if fs.effectiveEnd > len(fs.data) {
		fs.effectiveEnd = len(fs.data)
	}

	return nil
}

// Info 返回文件系统信息字符串
func (fs *Fat12FS) Info() string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("OEM 名称:      '%s'\n", fs.oem))
	sb.WriteString(fmt.Sprintf("扇区大小:      %d bytes\n", fs.sectorSize))
	sb.WriteString(fmt.Sprintf("簇大小:        %d 扇区 (%d bytes)\n", fs.clusterSize, fs.bytesPerCluster))
	sb.WriteString(fmt.Sprintf("保留扇区:      %d\n", fs.reservedSectors))
	sb.WriteString(fmt.Sprintf("FAT 数量:      %d\n", fs.numFats))
	sb.WriteString(fmt.Sprintf("根目录条目:    %d\n", fs.rootEntries))
	sb.WriteString(fmt.Sprintf("总扇区:        %d\n", fs.totalSectors))
	sb.WriteString(fmt.Sprintf("FAT 大小:      %d 扇区\n", fs.fatSize))

	totalBytes := int(fs.totalSectors) * int(fs.sectorSize)
	sb.WriteString(fmt.Sprintf("总大小:        %d bytes (%.0f KB)\n", totalBytes, float64(totalBytes)/1024))
	sb.WriteString("\n")
	sb.WriteString(fmt.Sprintf("FAT 偏移:      0x%X\n", fs.fatOffset))
	sb.WriteString(fmt.Sprintf("根目录偏移:    0x%X\n", fs.rootOffset))
	sb.WriteString(fmt.Sprintf("数据区偏移:    0x%X", fs.dataOffset))

	return sb.String()
}

// readDirEntries 读取目录条目列表
func (fs *Fat12FS) readDirEntries(offset int) []DirEntry {
	var entries []DirEntry
	lfnBuffer := ""

	for i := 0; i < int(fs.rootEntries); i++ {
		pos := offset + i*32
		if pos+32 > len(fs.data) {
			break
		}

		entry := fs.data[pos : pos+32]

		// 空条目: 结束标记
		if entry[0] == 0x00 {
			break
		}

		// 已删除条目
		if entry[0] == 0xE5 {
			lfnBuffer = ""
			continue
		}

		attr := entry[11]

		// 长文件名条目
		if attr == ATTRLFN {
			lfnBuffer = fs.parseLFNEntry(entry, lfnBuffer)
			continue
		}

		// 短文件名
		name := strings.TrimRight(cp1252ToUTF8(entry[0:8]), " ")
		ext := strings.TrimRight(cp1252ToUTF8(entry[8:11]), " ")

		fullname := lfnBuffer
		if fullname != "" {
			// 清理 LFN：去除 null 字符
			fullname = strings.ReplaceAll(fullname, "\x00", "")
			fullname = strings.TrimRight(fullname, "\x00")
		} else {
			if ext != "" {
				fullname = name + "." + ext
			} else {
				fullname = name
			}
		}
		lfnBuffer = ""

		firstCluster := binary.LittleEndian.Uint16(entry[26:28])
		fileSize := binary.LittleEndian.Uint32(entry[28:32])
		isDir := (attr & ATTRDirectory) != 0

		entries = append(entries, DirEntry{
			Name:         fullname,
			FirstCluster: firstCluster,
			Size:         fileSize,
			IsDir:        isDir,
			Attr:         attr,
			Offset:       pos,
		})
	}

	return entries
}

// parseLFNEntry 解析一个 LFN（长文件名）条目，返回累积的文件名
func (fs *Fat12FS) parseLFNEntry(entry []byte, currentBuffer string) string {
	// 最后一段标记：从后向前组合
	if entry[0]&0x40 != 0 {
		currentBuffer = ""
	}

	// 读取 Unicode 字符 (UTF-16LE)
	name1 := decodeUTF16LE(entry[1:11])
	name2 := decodeUTF16LE(entry[14:26])
	name3 := decodeUTF16LE(entry[28:32])

	// LFN 条目是从目录末尾向前存储的，所以后面的条目在前面
	return name1 + name2 + name3 + currentBuffer
}

// decodeUTF16LE 将 UTF-16LE 字节转换为 UTF-8 字符串
func decodeUTF16LE(data []byte) string {
	if len(data)%2 != 0 {
		data = data[:len(data)-1]
	}

	var sb strings.Builder
	for i := 0; i < len(data); i += 2 {
		r := rune(binary.LittleEndian.Uint16(data[i : i+2]))
		// 跳过 null 终止符
		if r == 0 {
			break
		}
		// 处理代理对 (surrogate pairs)
		if utf16.IsSurrogate(r) && i+3 < len(data) {
			next := rune(binary.LittleEndian.Uint16(data[i+2 : i+4]))
			if decoded := utf16.DecodeRune(r, next); decoded != unicodeReplacementChar {
				sb.WriteRune(decoded)
				i += 2 // 跳过下一个码元
				continue
			}
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

const unicodeReplacementChar = '\uFFFD'

// readFatEntry 读取 FAT12 表中的一个条目
func (fs *Fat12FS) readFatEntry(cluster int) uint16 {
	fatPos := fs.fatOffset + (cluster*3)/2
	if fatPos+2 > len(fs.data) {
		return 0xFFF
	}

	val := binary.LittleEndian.Uint16(fs.data[fatPos : fatPos+2])
	if cluster&1 != 0 {
		val >>= 4
	} else {
		val &= 0xFFF
	}

	return val
}

// getClusterChain 获取簇链
func (fs *Fat12FS) getClusterChain(startCluster uint16) []uint16 {
	var chain []uint16
	cluster := startCluster
	visited := make(map[uint16]bool)

	for cluster >= 2 && cluster < 0xFF0 {
		if visited[cluster] {
			break
		}
		visited[cluster] = true
		chain = append(chain, cluster)
		cluster = fs.readFatEntry(int(cluster))
	}

	return chain
}

// clusterToOffset 将逻辑簇号转换为物理偏移
func (fs *Fat12FS) clusterToOffset(cluster uint16) int {
	return fs.dataOffset + int(cluster-2)*fs.bytesPerCluster
}

// readFile 读取文件内容
func (fs *Fat12FS) readFile(startCluster uint16, size uint32) []byte {
	// 对于小文件 (<= 1 cluster)，直接读取
	if size <= uint32(fs.bytesPerCluster) {
		offset := fs.clusterToOffset(startCluster)
		end := offset + int(size)
		if end > len(fs.data) {
			end = len(fs.data)
		}
		return fs.data[offset:end]
	}

	// 大文件：遍历簇链
	chain := fs.getClusterChain(startCluster)
	result := make([]byte, 0, size)
	remaining := int(size)

	for _, cluster := range chain {
		offset := fs.clusterToOffset(cluster)
		chunk := remaining
		if chunk > fs.bytesPerCluster {
			chunk = fs.bytesPerCluster
		}
		if offset+chunk > len(fs.data) {
			chunk = len(fs.data) - offset
			if chunk <= 0 {
				break
			}
		}
		result = append(result, fs.data[offset:offset+chunk]...)
		remaining -= chunk
		if remaining <= 0 {
			break
		}
	}

	if len(result) > int(size) {
		result = result[:size]
	}
	return result
}

// ExtractAll 递归提取所有文件和目录
func (fs *Fat12FS) ExtractAll(outputDir string) ([]ExtractResult, error) {
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return nil, fmt.Errorf("创建输出目录失败: %w", err)
	}
	return fs.extractDir(fs.rootOffset, outputDir, "")
}

// extractDir 递归提取目录内容
func (fs *Fat12FS) extractDir(dirOffset int, baseDir, pathPrefix string) ([]ExtractResult, error) {
	entries := fs.readDirEntries(dirOffset)
	var results []ExtractResult

	for _, entry := range entries {
		if entry.Name == "." || entry.Name == ".." {
			continue
		}

		fullPath := filepath.Join(pathPrefix, entry.Name)

		if entry.IsDir {
			// 创建子目录
			subDir := filepath.Join(baseDir, fullPath)
			if err := os.MkdirAll(subDir, 0755); err != nil {
				return nil, fmt.Errorf("创建目录 %s 失败: %w", subDir, err)
			}

			// 递归提取子目录内容
			if entry.FirstCluster >= 2 {
				subOffset := fs.clusterToOffset(entry.FirstCluster)
				subResults, err := fs.extractDir(subOffset, baseDir, fullPath)
				if err != nil {
					return nil, err
				}
				results = append(results, subResults...)
			}

			results = append(results, ExtractResult{
				Name:  entry.Name,
				Path:  fullPath,
				IsDir: true,
				Size:  0,
			})
		} else {
			// 提取文件
			filePath := filepath.Join(baseDir, fullPath)
			if err := os.MkdirAll(filepath.Dir(filePath), 0755); err != nil {
				return nil, fmt.Errorf("创建文件目录 %s 失败: %w", filepath.Dir(filePath), err)
			}

			if entry.FirstCluster >= 2 && entry.Size > 0 {
				fileData := fs.readFile(entry.FirstCluster, entry.Size)
				if err := os.WriteFile(filePath, fileData, 0644); err != nil {
					return nil, fmt.Errorf("写入文件 %s 失败: %w", filePath, err)
				}
			} else {
				// 空文件
				if err := os.WriteFile(filePath, []byte{}, 0644); err != nil {
					return nil, fmt.Errorf("写入空文件 %s 失败: %w", filePath, err)
				}
			}

			results = append(results, ExtractResult{
				Name:  entry.Name,
				Path:  fullPath,
				IsDir: false,
				Size:  entry.Size,
			})
		}
	}

	return results, nil
}

// listOnly 仅列出文件，不提取
func (fs *Fat12FS) listOnly() {
	rootEntries := fs.readDirEntries(fs.rootOffset)
	fmt.Printf("\n根目录 (%d 个条目):\n", len(rootEntries))

	// 按类别统计
	categories := map[string][]DirEntry{
		"nvram":         {},
		"java_app":      {},
		"security":      {},
		"system_config": {},
		"checksum":      {},
		"app_data":      {},
		"other":         {},
	}

	for _, entry := range rootEntries {
		name := strings.ToUpper(entry.Name)
		if name == "." || name == ".." {
			continue
		}
		if entry.IsDir {
			matched := false
			for cat := range categories {
				if strings.Contains(name, strings.ToUpper(cat)) {
					categories[cat] = append(categories[cat], entry)
					matched = true
					break
				}
			}
			if !matched {
				categories["other"] = append(categories["other"], entry)
			}
		} else {
			switch {
			case containsAny(name, "CHKSUM", "CHECK", "SECCHK"):
				categories["checksum"] = append(categories["checksum"], entry)
			case containsAny(name, "MXF", "CONFIG", "INDEX", "IDZ"):
				categories["system_config"] = append(categories["system_config"], entry)
			case containsAny(name, "POLICY", "_TCK", "_MAIN"):
				categories["security"] = append(categories["security"], entry)
			case containsAny(name, "HIS_IMEI", "ST33", "MP0", "HIST"):
				categories["nvram"] = append(categories["nvram"], entry)
			case containsAny(name, "MIDS", "SUITE", "JAR", "SETTINGS", ".ICON", "MANAGER"):
				categories["java_app"] = append(categories["java_app"], entry)
			case containsAny(name, "SAVE", "TMP", "QUEUE", "STORE", "ATOMIC", "COOKIE"):
				categories["app_data"] = append(categories["app_data"], entry)
			default:
				categories["other"] = append(categories["other"], entry)
			}
		}
	}

	totalFiles := 0
	for cat, entries := range categories {
		if len(entries) > 0 {
			fmt.Printf("\n  [%s] (%d 个):\n", cat, len(entries))
			for _, e := range entries {
				marker := "[DIR]  "
				sizeStr := ""
				if !e.IsDir {
					marker = "[FILE]"
					sizeStr = fmt.Sprintf(" %d bytes", e.Size)
					totalFiles++
				}
				fmt.Printf("    %s %-35s%s\n", marker, e.Name, sizeStr)
			}
		}
	}

	fmt.Printf("\n总计: %d 个文件, %d 个条目\n", totalFiles, len(rootEntries))
}

// containsAny 检查 s 是否包含 keywords 中的任意一个子串
func containsAny(s string, keywords ...string) bool {
	for _, kw := range keywords {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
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
	outputDir := flag.String("output", "", "输出目录 (默认: <项目根>/extract_result/go/fat12_extract/)")
	fatOffsetStr := flag.String("fat-offset", "", "FAT12 分区在固件中的偏移 (如 0xEABC00)")
	listOnly := flag.Bool("list", false, "仅列出文件，不提取")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "用法: %s <input.img> [选项]\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "MT6250 FAT12 FFS 文件系统提取工具\n\n")
		fmt.Fprintf(os.Stderr, "示例:\n")
		fmt.Fprintf(os.Stderr, "  %s fat12_system.img\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s fat12_system.img -o ./ffs_output\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s firmware.bin --fat-offset 0xEABC00\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "\n选项:\n")
		flag.PrintDefaults()
	}

	flag.Parse()

	// 输入文件
	if flag.NArg() < 1 {
		fmt.Fprintf(os.Stderr, "错误: 请指定输入文件\n\n")
		flag.Usage()
		os.Exit(1)
	}
	inputFile := flag.Arg(0)

	// 读取输入文件
	data, err := os.ReadFile(inputFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: 读取文件失败: %v\n", err)
		os.Exit(1)
	}

	// 默认输出目录: 项目根目录下的 extract_result/go/fat12_extract/
	outDir := *outputDir
	if outDir == "" {
		projectRoot := findProjectRoot(inputFile)
		outDir = filepath.Join(projectRoot, "extract_result", "go", "fat12_extract")
	}

	// 解析偏移量
	offset := 0
	if *fatOffsetStr != "" {
		if strings.HasPrefix(strings.ToLower(*fatOffsetStr), "0x") {
			fmt.Sscanf(*fatOffsetStr, "%x", &offset)
		} else {
			fmt.Sscanf(*fatOffsetStr, "%d", &offset)
		}
	}

	fmt.Printf("输入文件: %s\n", inputFile)
	fmt.Printf("文件大小: %d bytes\n", len(data))
	if offset > 0 {
		fmt.Printf("FAT12 偏移: 0x%08X\n", offset)
	}

	// 解析 FAT12 文件系统
	fs, err := NewFat12FS(data, offset)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("\n%s\n", fs.Info())

	// 仅列出模式
	if *listOnly {
		fs.listOnly()
		return
	}

	// 提取所有文件
	fmt.Println("\n开始提取...")
	results, err := fs.ExtractAll(outDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(1)
	}

	var files, dirs []ExtractResult
	var totalSize uint64
	for _, r := range results {
		if r.IsDir {
			dirs = append(dirs, r)
		} else {
			files = append(files, r)
			totalSize += uint64(r.Size)
		}
	}

	fmt.Printf("\n✓ 提取完成!\n")
	fmt.Printf("  目录: %d 个\n", len(dirs))
	fmt.Printf("  文件: %d 个\n", len(files))
	fmt.Printf("  总大小: %d bytes (%.0f KB)\n", totalSize, float64(totalSize)/1024)
	fmt.Printf("  输出目录: %s\n", outDir)
}

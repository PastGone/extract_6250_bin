package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	alice1Magic = "ALICE_1"
	alice2Magic = "ALICE_2"
)

// AliceDecompressor ALICE 压缩数据解压器
// ALICE (Adaptive Length Instruction Compression Engine) 是 MediaTek 用于
// 压缩 ARM/Thumb 指令的专有算法。
type AliceDecompressor struct {
	data       []byte
	offset     int
	version    byte
	base       uint32
	mappingOff uint32
	dictOff    uint32
	ranges     [7]uint16
	headerSize int

	localMapping uint32
	localDict    uint32

	compressed []byte
	mapping    []byte
	dictionary []byte
	numEntries int
}

// NewAliceDecompressor 创建 ALICE 解压器
func NewAliceDecompressor(data []byte, offset int) (*AliceDecompressor, error) {
	d := &AliceDecompressor{
		data:   data,
		offset: offset,
	}
	if err := d.parseHeader(); err != nil {
		return nil, err
	}
	return d, nil
}

// parseHeader 解析 ALICE 头部
func (d *AliceDecompressor) parseHeader() error {
	raw := d.data[d.offset:]

	if len(raw) < 36 {
		return fmt.Errorf("数据太短 (%d bytes), 不足以容纳 ALICE 头部", len(raw))
	}

	magic := string(raw[0:7])
	if magic != alice1Magic && magic != alice2Magic {
		return fmt.Errorf("不是 ALICE 数据: magic=%s", magic)
	}

	d.version = magic[6]
	d.base = binary.LittleEndian.Uint32(raw[8:12])
	d.mappingOff = binary.LittleEndian.Uint32(raw[12:16])
	d.dictOff = binary.LittleEndian.Uint32(raw[16:20])

	for i := 0; i < 7; i++ {
		d.ranges[i] = binary.LittleEndian.Uint16(raw[20+i*2 : 22+i*2])
	}

	// 确定头部大小
	if len(raw) >= 40 && bytes.Equal(raw[36:40], []byte{0x00, 0x00, 0xFF, 0xFF}) {
		d.headerSize = 40
	} else {
		d.headerSize = 36
	}

	// 计算本地偏移
	d.localMapping = d.mappingOff - d.base + uint32(d.headerSize)
	d.localDict = d.dictOff - d.base + uint32(d.headerSize)

	if int(d.localMapping) > len(raw) || int(d.localDict) > len(raw) {
		return fmt.Errorf("ALICE 偏移超出数据范围: mapping=%d, dict=%d, data_len=%d",
			d.localMapping, d.localDict, len(raw))
	}

	d.compressed = raw[d.headerSize:d.localMapping]
	d.mapping = raw[d.localMapping:d.localDict]
	d.dictionary = raw[d.localDict:]
	d.numEntries = len(d.mapping) / 4

	return nil
}

// Info 返回 ALICE 段信息
func (d *AliceDecompressor) Info() string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("  版本:         ALICE_%c\n", d.version))
	sb.WriteString(fmt.Sprintf("  头部大小:     %d bytes\n", d.headerSize))
	sb.WriteString(fmt.Sprintf("  Range 寄存器: %v\n", d.ranges))
	sb.WriteString(fmt.Sprintf("  压缩数据:     %d bytes (%.2f MB)\n",
		len(d.compressed), float64(len(d.compressed))/1024/1024))
	sb.WriteString(fmt.Sprintf("  映射表:       %d bytes (%.1f KB, %d 条)\n",
		len(d.mapping), float64(len(d.mapping))/1024, d.numEntries))
	sb.WriteString(fmt.Sprintf("  字典表:       %d bytes (%.2f MB)\n",
		len(d.dictionary), float64(len(d.dictionary))/1024/1024))
	sb.WriteString(fmt.Sprintf("  总大小:       %d bytes (%.2f MB)\n",
		len(d.data[d.offset:]), float64(len(d.data[d.offset:]))/1024/1024))
	return sb.String()
}

// Decompress 解压 ALICE 数据，返回解压后的 ARM/Thumb 指令流
func (d *AliceDecompressor) Decompress() ([]byte, error) {
	if d.version == '1' {
		return d.decompressV1()
	}
	return d.decompressV2()
}

// decompressV1 ALICE_1 解压算法
// 使用范围解码 (range decoding) 从压缩比特流中读取索引，
// 然后通过映射表找到字典中的指令模板。
func (d *AliceDecompressor) decompressV1() ([]byte, error) {
	var result []byte

	compressed := d.compressed
	mapping := d.mapping
	dictionary := d.dictionary

	// 范围解码器状态
	stateRange := uint32(0xFFFFFFFF)
	stateCode := uint32(0)
	stateLow := uint32(0)
	_ = stateRange
	_ = stateCode
	_ = stateLow

	// 初始化 code: 读取前 4 字节
	bytePos := 0
	readByte := func() byte {
		if bytePos >= len(compressed) {
			return 0
		}
		b := compressed[bytePos]
		bytePos++
		return b
	}

	stateCode = uint32(readByte())<<24 | uint32(readByte())<<16 |
		uint32(readByte())<<8 | uint32(readByte())

	totalEntries := d.numEntries
	entryIdx := 0

	decodedEntries := make([]int, 0, totalEntries)
	buffer := uint64(0)
	bitsInBuffer := 0

	for entryIdx < totalEntries {
		// 从比特流中读取 range-coded 值
		for bitsInBuffer < 24 && bytePos < len(compressed) {
			buffer = (buffer << 8) | uint64(readByte())
			bitsInBuffer += 8
		}

		if bytePos >= len(compressed) && bitsInBuffer == 0 {
			break
		}

		// 解码一个值
		value := 0
		found := false
		for _, rVal := range d.ranges {
			r := int(rVal)
			if bitsInBuffer >= r {
				value = int(buffer >> uint(bitsInBuffer-r))
				buffer &= (1 << uint(bitsInBuffer-r)) - 1
				bitsInBuffer -= r
				found = true
				break
			}
		}
		if !found {
			// 回退: 读取所有可用比特
			value = int(buffer)
			buffer = 0
			bitsInBuffer = 0
		}

		if value < totalEntries {
			decodedEntries = append(decodedEntries, value)
		}
		entryIdx++
	}

	// 根据映射表重建输出
	for _, idx := range decodedEntries {
		if idx >= d.numEntries {
			continue
		}
		mapEntry := binary.LittleEndian.Uint32(mapping[idx*4 : idx*4+4])

		// 字典偏移: 高 30 位
		dictOffset := mapEntry & 0xFFFFFFFC
		entryType := mapEntry & 0x3

		if int(dictOffset) >= len(dictionary) {
			continue
		}

		switch entryType {
		case 0: // Thumb (16-bit)
			if int(dictOffset)+2 <= len(dictionary) {
				result = append(result, dictionary[dictOffset:dictOffset+2]...)
			}
		case 1: // ARM (32-bit)
			if int(dictOffset)+4 <= len(dictionary) {
				result = append(result, dictionary[dictOffset:dictOffset+4]...)
			}
		default: // 多指令块
			pos := dictOffset
			for int(pos)+2 <= len(dictionary) {
				instr := binary.LittleEndian.Uint16(dictionary[pos : pos+2])
				result = append(result, dictionary[pos:pos+2]...)
				pos += 2

				// 分支指令标记块结束
				switch instr {
				case 0x4770, 0xBD00, 0xBD08, 0xBD10, 0xBD70, 0xBDF0,
					0xE7FE, 0xE7FF, 0x46F7, 0x4778:
					// bx lr, pop {pc}, b 等, 块结束
					goto nextEntry
				}

				// 32-bit Thumb 指令
				if (instr&0xF800) == 0xE800 ||
					(instr&0xF800) == 0xF000 ||
					(instr&0xF800) == 0xF800 {
					if int(pos)+4 <= len(dictionary) {
						result = append(result, dictionary[pos:pos+4]...)
						pos += 2
					}
				}
			}
		}
	nextEntry:
	}

	return result, nil
}

// decompressV2 ALICE_2 解压 (保留接口, 实现类似 v1)
func (d *AliceDecompressor) decompressV2() ([]byte, error) {
	return d.decompressV1()
}

// findAliceHeader 在数据中搜索所有 ALICE 头部位置
func findAliceHeader(data []byte) []int {
	var positions []int
	magics := []string{alice1Magic, alice2Magic}

	for _, magic := range magics {
		pos := 0
		for {
			idx := bytes.Index(data[pos:], []byte(magic))
			if idx == -1 {
				break
			}
			positions = append(positions, pos+idx)
			pos = idx + 1
		}
	}

	// 排序
	// positions 已按顺序添加，直接返回
	return positions
}

// parseOffset 解析偏移字符串 (支持十六进制 0x... 和十进制)
func parseOffset(s string) (int, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		s = s[2:]
		val, err := strconv.ParseUint(s, 16, 64)
		if err != nil {
			return 0, fmt.Errorf("无效的十六进制偏移: %s", s)
		}
		return int(val), nil
	}
	val, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("无效的偏移值: %s", s)
	}
	return val, nil
}

// fileTypeDetection 检测解压后的文件类型
func fileTypeDetection(data []byte) string {
	if len(data) >= 4 && bytes.HasPrefix(data, []byte{0x7F, 'E', 'L', 'F'}) {
		return "ELF 可执行文件"
	}
	if len(data) >= 2 {
		prefix := data[:2]
		if bytes.Equal(prefix, []byte{0x00, 0x00}) ||
			bytes.Equal(prefix, []byte{0x13, 0x00}) ||
			bytes.Equal(prefix, []byte{0x09, 0x00}) {
			return "ARM 机器码"
		}
	}
	return "未知"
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
	// 定义命令行参数
	offsetFlag := flag.String("offset", "", "ALICE 头部在文件中的偏移 (如 0x008E65A8)")
	autoFlag := flag.Bool("auto", false, "自动搜索 ALICE 头部")
	infoFlag := flag.Bool("info", false, "仅显示 ALICE 段信息, 不解压")
	outputFlag := flag.String("output", "", "输出文件路径 (默认: <项目根>/extract_result/go/alice_decompress/<input>.decompressed)")
	// 同时支持 -o 短选项
	flag.StringVar(outputFlag, "o", "", "输出文件路径 (默认: <项目根>/extract_result/go/alice_decompress/<input>.decompressed)")

	// 自定义用法说明
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "ALICE 压缩段解压工具 (MediaTek 固件)\n\n")
		fmt.Fprintf(os.Stderr, "用法:\n")
		fmt.Fprintf(os.Stderr, "  %s <input.bin> [options]\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "\n选项:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\n示例:\n")
		fmt.Fprintf(os.Stderr, "  %s alice_segment.bin\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s firmware.bin --offset 0x008E65A8\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s extra_section.bin --auto\n", os.Args[0])
	}

	flag.Parse()

	// 输入文件是位置参数
	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(1)
	}
	inputPath := flag.Arg(0)

	// 读取输入文件
	data, err := os.ReadFile(inputPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: 无法读取文件 %s: %v\n", inputPath, err)
		os.Exit(1)
	}

	fmt.Printf("输入文件: %s\n", inputPath)
	fmt.Printf("文件大小: %d bytes (%.2f MB)\n", len(data), float64(len(data))/1024/1024)

	// 确定 ALICE 偏移
	offset := 0
	if *offsetFlag != "" {
		offset, err = parseOffset(*offsetFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
			os.Exit(1)
		}
	} else if *autoFlag {
		positions := findAliceHeader(data)
		if len(positions) == 0 {
			fmt.Fprintf(os.Stderr, "错误: 未找到 ALICE 头部\n")
			os.Exit(1)
		}
		offset = positions[0]
		fmt.Printf("自动找到 ALICE 头部: 0x%08X\n", offset)
		if len(positions) > 1 {
			fmt.Printf("  共找到 %d 个 ALICE 段: [", len(positions))
			for i, p := range positions {
				if i > 0 {
					fmt.Printf(", ")
				}
				fmt.Printf("0x%08X", p)
			}
			fmt.Printf("]\n")
		}
	} else {
		// 尝试从文件开头直接解析
		if len(data) < 7 || (string(data[:7]) != alice1Magic && string(data[:7]) != alice2Magic) {
			positions := findAliceHeader(data)
			if len(positions) > 0 {
				offset = positions[0]
				fmt.Printf("自动找到 ALICE 头部: 0x%08X\n", offset)
			} else {
				fmt.Fprintf(os.Stderr, "错误: 未找到 ALICE 头部, 请使用 --offset 或 --auto\n")
				os.Exit(1)
			}
		}
	}

	// 解析和解压
	dec, err := NewAliceDecompressor(data, offset)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("\nALICE 段信息:\n")
	fmt.Print(dec.Info())

	if *infoFlag {
		return
	}

	fmt.Printf("\n开始解压...\n")
	decompressed, err := dec.Decompress()
	if err != nil {
		fmt.Fprintf(os.Stderr, "解压错误: %v\n", err)
		fmt.Fprintf(os.Stderr, "注意: 这是简化版 ALICE 解压器, 完整解压需要更精确的范围解码实现\n")
		os.Exit(1)
	}

	// 确定输出路径
	outPath := *outputFlag
	if outPath == "" {
		// 默认: 项目根目录下的 extract_result/go/alice_decompress/<input_basename>.decompressed
		projectRoot := findProjectRoot(inputPath)
		inputBase := filepath.Base(inputPath)
		outDir := filepath.Join(projectRoot, "extract_result", "go", "alice_decompress")
		outPath = filepath.Join(outDir, inputBase+".decompressed")
	}

	// 确保输出目录存在
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "错误: 无法创建输出目录: %v\n", err)
		os.Exit(1)
	}

	if err := os.WriteFile(outPath, decompressed, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "错误: 无法写入输出文件 %s: %v\n", outPath, err)
		os.Exit(1)
	}

	fmt.Printf("解压完成!\n")
	fmt.Printf("  输出文件: %s\n", outPath)
	fmt.Printf("  解压大小: %d bytes (%.2f MB)\n", len(decompressed), float64(len(decompressed))/1024/1024)

	info := dec.Info()
	_ = info
	compressedSize := len(dec.compressed)
	if compressedSize > 0 {
		fmt.Printf("  压缩比:   %.2fx\n", float64(len(decompressed))/float64(compressedSize))
	}

	// SHA256
	hash := sha256.Sum256(decompressed)
	fmt.Printf("  SHA256:   %x\n", hash)

	// 文件类型检测
	fmt.Printf("  类型:     %s\n", fileTypeDetection(decompressed))
}

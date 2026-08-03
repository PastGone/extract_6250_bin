package main

import (
	"crypto/sha256"
	"encoding/binary"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	alice1Magic = "ALICE_1"
	alice2Magic = "ALICE_2"
)

// MappingEntry 映射表条目
type MappingEntry struct {
	Addr   uint32 // 24-bit 压缩数据地址
	Length uint32 // 块长度
}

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
	ranges     [8]uint16 // 7 from header + 16 for the raw range (0x7)
	headerSize int
	blockSize  uint16

	compressed []byte
	mappings   []MappingEntry
	dictionary []uint16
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

	fmt.Printf("找到 %s 魔数\n", magic)
	d.version = magic[6]
	d.base = binary.LittleEndian.Uint32(raw[8:12])
	d.mappingOff = binary.LittleEndian.Uint32(raw[12:16])
	d.dictOff = binary.LittleEndian.Uint32(raw[16:20])

	// 读取 7 个 range registers
	for i := 0; i < 7; i++ {
		d.ranges[i] = binary.LittleEndian.Uint16(raw[20+i*2 : 22+i*2])
	}
	// 第 8 个 range: 16 for infrequent instructions (0x70000 | instr) length 16+3=19
	d.ranges[7] = 16

	// 确定头部大小
	d.headerSize = 40 // ALICE_2 or ALICE_1 with full header
	if d.version == '1' {
		if len(raw) >= 40 {
			endBytes := raw[36:40]
			if endBytes[0] != 0x00 || endBytes[1] != 0x00 || endBytes[2] != 0xFF || endBytes[3] != 0xFF {
				d.headerSize = 36 // ALICE_1 with short header
			}
		} else {
			d.headerSize = 36
		}
	}

	// blocksize
	d.blockSize = 0
	if d.headerSize == 40 {
		d.blockSize = binary.LittleEndian.Uint16(raw[38:40])
	}
	if d.blockSize == 0 {
		d.blockSize = 64 // default
	}

	// 计算本地偏移
	localMapping := int(d.mappingOff - d.base + uint32(d.headerSize))
	localDict := int(d.dictOff - d.base + uint32(d.headerSize))

	if localMapping > len(raw) || localDict > len(raw) {
		return fmt.Errorf("ALICE 偏移超出数据范围: mapping=%d, dict=%d, data_len=%d",
			localMapping, localDict, len(raw))
	}

	d.compressed = raw[d.headerSize:localMapping]
	mappingRaw := raw[localMapping:localDict]
	dictRaw := raw[localDict:]

	// 解析映射表
	d.mappings = make([]MappingEntry, 0, len(mappingRaw)/4)
	for reads := 0; reads < len(mappingRaw); reads += 4 {
		mapping := binary.LittleEndian.Uint32(mappingRaw[reads : reads+4])
		addr := (mapping - d.base) & 0x00FFFFFF
		length := mapping & 0xFF000000
		if length != 0 {
			// FIXME hardcoded 26
			length = (((mapping & 0xFF000000) >> 26) + (3 * uint32(d.blockSize/2) >> 3)) + 1
		}
		fmt.Printf("映射条目 0x%08x addr 0x%08x len %d\n", mapping, addr, length)
		d.mappings = append(d.mappings, MappingEntry{Addr: addr, Length: length})
	}
	fmt.Printf("映射表长度: %d\n", len(d.mappings))
	if len(d.mappings) >= 2 {
		fmt.Printf("最后一个非零映射: 0x%08x, len = %d\n",
			d.mappings[len(d.mappings)-2].Addr, d.mappings[len(d.mappings)-2].Length)
	}

	// 解析字典
	d.dictionary = make([]uint16, 0, len(dictRaw)/2)
	for reads := 0; reads < len(dictRaw); reads += 2 {
		instr := binary.LittleEndian.Uint16(dictRaw[reads : reads+2])
		d.dictionary = append(d.dictionary, instr)
	}
	fmt.Printf("读取 %d 个字典条目\n", len(d.dictionary))
	if len(d.dictionary) >= 4 {
		fmt.Printf("--- 前几个: %v\n", d.dictionary[0:4])
	}
	if len(d.dictionary) >= 1 {
		fmt.Printf("--- 最后一个: 0x%04x\n", d.dictionary[len(d.dictionary)-1])
	}

	return nil
}

// Info 返回 ALICE 段信息
func (d *AliceDecompressor) Info() string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("  文件大小:     %d bytes\n", len(d.data[d.offset:])))
	sb.WriteString(fmt.Sprintf("  版本:         ALICE_%c\n", d.version))
	sb.WriteString(fmt.Sprintf("  Base:         0x%08x\n", d.base))
	sb.WriteString(fmt.Sprintf("  头部大小:     %d bytes\n", d.headerSize))
	sb.WriteString(fmt.Sprintf("  Blocksize:    %d bytes (%d instructions)\n", d.blockSize, d.blockSize/2))
	sb.WriteString(fmt.Sprintf("  Range 寄存器: %v\n", d.ranges))
	sb.WriteString(fmt.Sprintf("  压缩数据:     0x%08x, len 0x%08x (%d bytes)\n",
		d.headerSize, len(d.compressed), len(d.compressed)))
	sb.WriteString(fmt.Sprintf("  映射表:       0x%08x, len 0x%08x (%d bytes, %d 条)\n",
		d.mappingOff-d.base+uint32(d.headerSize),
		d.dictOff-d.mappingOff, len(d.mappings)*4, len(d.mappings)))
	dictLen := len(d.data[d.offset:]) - int(d.dictOff-d.base+uint32(d.headerSize))
	sb.WriteString(fmt.Sprintf("  字典表:       0x%08x, len 0x%08x (%d bytes)\n",
		d.dictOff-d.base+uint32(d.headerSize), dictLen, dictLen))
	return sb.String()
}

// bitReader 位读取器
type bitReader struct {
	data []byte
	pos  int // bit position
}

func newBitReader(data []byte) *bitReader {
	return &bitReader{data: data, pos: 0}
}

// readBits 读取 n 位，无符号
func (br *bitReader) readBits(n int) (uint64, error) {
	if n <= 0 {
		return 0, nil
	}
	if br.pos+n > len(br.data)*8 {
		// 剩余不足，返回 0
		return 0, fmt.Errorf("比特流结束")
	}
	var result uint64
	for i := 0; i < n; i++ {
		byteIdx := br.pos / 8
		bitIdx := 7 - (br.pos % 8) // MSB first
		bit := (br.data[byteIdx] >> uint(bitIdx)) & 1
		result = (result << 1) | uint64(bit)
		br.pos++
	}
	return result, nil
}

// countOnesInNext64 计算接下来 64 位中 1 的数量（如果不足则取剩余）
func (br *bitReader) countOnesInNext64() int {
	count := 0
	end := br.pos + 64
	if end > len(br.data)*8 {
		end = len(br.data) * 8
	}
	for p := br.pos; p < end; p++ {
		byteIdx := p / 8
		bitIdx := 7 - (p % 8)
		if (br.data[byteIdx]>>uint(bitIdx))&1 == 1 {
			count++
		}
	}
	return count
}

// Decompress 解压 ALICE 数据，返回解压后的 ARM/Thumb 指令流
func (d *AliceDecompressor) Decompress(noTranslate bool) ([]byte, error) {
	fmt.Printf("加载压缩的 alice %d bytes\n", len(d.compressed))

	// ========== 第一步: 位解包 ==========
	fmt.Println("正在解包 alice...")
	aliceBin, err := d.bitUnpack()
	if err != nil {
		return nil, err
	}
	fmt.Println("完成")

	// ========== 第二步: BL/BLX 反翻译 ==========
	buff := make([]byte, len(aliceBin))
	copy(buff, aliceBin)
	if !noTranslate {
		fmt.Println("BL/BLX 地址反翻译...")
		buff = untranslateBlBlx(buff)
		fmt.Println("完成")
	} else {
		fmt.Println("跳过 BL/BLX 地址反翻译")
	}

	fmt.Printf("写入 alice %d bytes\n", len(buff))
	return buff, nil
}

// bitUnpack 位解包核心算法
func (d *AliceDecompressor) bitUnpack() ([]byte, error) {
	var result []byte

	br := newBitReader(d.compressed)

	// Range register dependent vectors
	starts := make([]int, 8) // 0..7, each 3 bits long
	for i := 0; i < 8; i++ {
		starts[i] = i
	}

	prefixes := make([]uint64, 8)
	lengths := make([]int, 8)
	for i := 0; i < 8; i++ {
		prefixes[i] = uint64(starts[i]) << uint(d.ranges[i])
		lengths[i] = int(d.ranges[i]) + 3
	}

	rangeRegsPow := make([]int, 8)
	rangeRegsPow[0] = 0
	for i := 1; i < 8; i++ {
		rangeRegsPow[i] = int(math.Pow(2, float64(d.ranges[i-1])))
	}

	bitPtr := 0
	numBlocks := 0
	bytesWritten := 0
	_ = bitPtr
	lastBlockBitPtr := 0
	matchedBlocks := 0
	lastBlock := false
	var lastInstr *uint16

	// mapping addrs set for fast lookup
	mappingAddrs := make(map[uint32]bool)
	for _, m := range d.mappings {
		mappingAddrs[m.Addr] = true
	}

	// The loop bound: mapping table addr + len of the last entry
	lastMapping := d.mappings[len(d.mappings)-1]
	maxBitPos := int(lastMapping.Addr+lastMapping.Length) * 8

	for br.pos < maxBitPos && br.pos < len(br.data)*8 {
		// Check if we've done a block
		if d.blockSize != 0 && (bytesWritten%int(d.blockSize)) == 0 {
			// FFW to the next byte offset
			if br.pos%8 != 0 {
				br.pos = br.pos + (8 - (br.pos % 8))
			}

			// Check every even block against mapping table
			if numBlocks%2 == 0 {
				if mappingAddrs[uint32(br.pos/8)] {
					matchedBlocks++
				}
			}
			lastBlockBitPtr = br.pos
			numBlocks++

			// FIXME EOF detection hack
			if float64(numBlocks)/2.0/float64(len(d.mappings)-1) > 0.999 {
				fmt.Println("--- 可能是最后一个块，正在扫描 EOF 签名指令")
				lastBlock = true
			}
		}
		_ = lastBlockBitPtr
		_ = matchedBlocks

		// Look for instruction header (3 bits prefix)
		found := false
		for si := 0; si < 8; si++ {
			s := starts[si]
			l := lengths[si]

			if br.pos+3 > len(br.data)*8 {
				break
			}
			prefix3, _ := br.peek3Bits()
			if int(prefix3) != s {
				continue
			}

			// FIXME EOF detection hack
			// 注意: 必须在读取指令前检查，与 Python 的 bitptr 行为一致
			// Python: bin(bitbuff[bitptr:bitptr+64].uint)[2:].count('1')
			if lastBlock && br.countOnesInNext64() < 2 {
				fmt.Println("--- 最后一个块，剩余零位较多 (< 2 of 64)。停止。")
				return result, nil
			}

			// Fetch the range encoded instruction
			if br.pos+l > len(br.data)*8 {
				break
			}
			instrBits, err := br.readBits(l)
			if err != nil {
				return result, nil
			}

			if lastBlock && instrBits == 1 && s == 0 && lastInstr != nil && *lastInstr == 0xeaff {
				fmt.Println("--- 最后一个块，检测到结束指令序列 (0xeaff, 0x0000)。停止。")
				return result, nil
			}

			// If encoded, look up in dictionary
			var originstr uint16
			if s != 0x7 {
				// Find the range (sum previous ranges to get correct index)
				low := 0
				for i := 0; i <= si; i++ {
					low += rangeRegsPow[i]
				}
				// Subtract the instruction prefix
				instridx := int(instrBits - prefixes[si])
				dictIdx := low + instridx
				if dictIdx >= 0 && dictIdx < len(d.dictionary) {
					originstr = d.dictionary[dictIdx]
				} else {
					originstr = uint16(instrBits & 0xffff)
				}
			} else {
				// Not encoded, simply extract the instruction
				originstr = uint16(instrBits & 0xffff)
			}

			tmp := originstr
			lastInstr = &tmp

			// Write decoded instruction
			decomp := make([]byte, 2)
			binary.LittleEndian.PutUint16(decomp, originstr)
			result = append(result, decomp...)
			bytesWritten += 2

			found = true
			break
		}
		if !found {
			// Could not match any prefix, advance 1 bit to prevent infinite loop
			br.pos++
		}
	}

	return result, nil
}

// peek3Bits 偷看接下来 3 位 (不移动指针)
func (br *bitReader) peek3Bits() (uint8, error) {
	if br.pos+3 > len(br.data)*8 {
		return 0, fmt.Errorf("比特流结束")
	}
	var result uint8
	for i := 0; i < 3; i++ {
		byteIdx := (br.pos + i) / 8
		bitIdx := 7 - ((br.pos + i) % 8)
		bit := (br.data[byteIdx] >> uint(bitIdx)) & 1
		result = (result << 1) | bit
	}
	return result, nil
}

// untranslateBlBlx BL/BLX 地址反翻译
// 与 alice.py 中的 translate_bl_blx 是反向操作
func untranslateBlBlx(buff []byte) []byte {
	ptr := 0
	blCount := 0
	blxCount := 0

	for ptr < len(buff)/2-1 {
		if (ptr+1)%32 == 0 {
			ptr++
			continue
		}

		instr := uint16(buff[ptr*2]) | (uint16(buff[ptr*2+1]) << 8)
		instr2 := uint16(buff[ptr*2+2]) | (uint16(buff[ptr*2+3]) << 8)

		if (instr & 0xf800) == 0xf000 {
			var upbits uint16
			if (instr2 & 0xf800) == 0xf800 { // bit 12 = 1, BL instruction
				upbits = 0xf800
				blCount++
			} else if (instr2 & 0xf800) == 0xe800 { // bit 12 = 0, BLX instruction
				upbits = 0xe800
				blxCount++
			} else {
				ptr++
				continue
			}

			var v10 int
			if instr&0x400 != 0 { // if J2 bit is set
				// Python: v10 = int((((instr & 0x7ff) << 0x0c) + ((instr2 & 0x7ff) << 1))/2) - (ptr-1) + 0x7ffffffe
				highBits := (uint32(instr&0x7ff) << 12)
				lowBits := (uint32(instr2&0x7ff) << 1)
				v10 = int((highBits+lowBits)/2) - (ptr - 1) + 0x7ffffffe
			} else {
				// Python: v10 = int((((instr & 0x7ff) << 0x0c) + ((instr2 & 0x7ff) << 1))/2) - (ptr-1) - 0x00000002
				highBits := (uint32(instr&0x7ff) << 12)
				lowBits := (uint32(instr2&0x7ff) << 1)
				v10 = int((highBits+lowBits)/2) - (ptr - 1) - 0x00000002
			}

			// reassemble branch target
			// Python: instr = (v10 >> 0x0b) & 0x7ff | 0xf000
			instr = uint16((v10>>0x0b)&0x7ff) | 0xf000
			// Python: instr2 = v10 & 0x7ff | upbits
			instr2 = uint16(v10&0x7ff) | upbits

			buff[ptr*2] = byte(instr & 0xff)
			buff[ptr*2+1] = byte((instr >> 8) & 0xff)
			buff[ptr*2+2] = byte(instr2 & 0xff)
			buff[ptr*2+3] = byte((instr2 >> 8) & 0xff)

			ptr++
		}
		ptr++
	}

	fmt.Printf("反翻译 %d bl 和 %d blx 指令\n", blCount*2, blxCount*2)
	return buff
}

// findAliceHeader 在数据中搜索所有 ALICE 头部位置
func findAliceHeader(data []byte) []int {
	var positions []int
	magics := []string{alice1Magic, alice2Magic}

	for _, magic := range magics {
		pos := 0
		for {
			idx := indexBytes(data[pos:], []byte(magic))
			if idx == -1 {
				break
			}
			positions = append(positions, pos+idx)
			pos = pos + idx + 1
		}
	}
	return positions
}

// indexBytes bytes.Index 的封装
func indexBytes(data, sub []byte) int {
	for i := 0; i <= len(data)-len(sub); i++ {
		match := true
		for j := 0; j < len(sub); j++ {
			if data[i+j] != sub[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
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
	if len(data) >= 4 && data[0] == 0x7F && data[1] == 'E' && data[2] == 'L' && data[3] == 'F' {
		return "ELF 可执行文件"
	}
	if len(data) >= 2 {
		prefix := data[:2]
		if (prefix[0] == 0x00 && prefix[1] == 0x00) ||
			(prefix[0] == 0x13 && prefix[1] == 0x00) ||
			(prefix[0] == 0x09 && prefix[1] == 0x00) {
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
	noTranslateFlag := flag.Bool("t", false, "禁用 BL/BLX 地址反翻译 (部分镜像需要此选项)")
	outputFlag := flag.String("output", "", "输出文件路径 (默认: <项目根>/extract_result/go/alice_decompress/<input>.decompressed)")
	flag.StringVar(outputFlag, "o", "", "输出文件路径 (默认: <项目根>/extract_result/go/alice_decompress/<input>.decompressed)")

	// 自定义用法说明
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "ALICE 压缩段解压工具 (MediaTek 固件)\n\n")
		fmt.Fprintf(os.Stderr, "用法:\n")
		fmt.Fprintf(os.Stderr, "  %s <input.bin> [options]\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "\n选项:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\n示例:\n")
		fmt.Fprintf(os.Stderr, "  %s ALICE\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -t ALICE  (禁用地址翻译)\n", os.Args[0])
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
	decompressed, err := dec.Decompress(*noTranslateFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "解压错误: %v\n", err)
		os.Exit(1)
	}

	// 确定输出路径
	outPath := *outputFlag
	if outPath == "" {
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

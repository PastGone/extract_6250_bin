package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// HistEntry 直方图条目
type HistEntry struct {
	Instr uint16 // 16-bit 指令
	Freq  int    // 出现频率
	Index int    // 在排序后列表中的索引
}

// ByFreqThenInstr 按频率降序，然后按指令值升序排序
type ByFreqThenInstr []HistEntry

func (a ByFreqThenInstr) Len() int      { return len(a) }
func (a ByFreqThenInstr) Swap(i, j int) { a[i], a[j] = a[j], a[i] }
func (a ByFreqThenInstr) Less(i, j int) bool {
	if a[i].Freq != a[j].Freq {
		return a[i].Freq > a[j].Freq // 频率降序
	}
	return a[i].Instr < a[j].Instr // 指令值升序
}

// AliceCompressor ALICE 压缩器
type AliceCompressor struct {
	buff []byte // 输入的 ALICE.bin 数据

	// 配置参数
	rangeRegs []uint32 // 范围寄存器
	codes     []uint8  // 范围代码 (3-bit prefix)
	starts    []uint32 // 范围起始值

	// 生成的数据
	magic    []byte            // 0x10000 bytes magic 向量
	fshist   map[uint16]uint32 // 指令 -> 范围编码后的值
	histList []HistEntry       // 排序后的直方图
}

// NewAliceCompressor 创建 ALICE 压缩器
func NewAliceCompressor(data []byte) *AliceCompressor {
	return &AliceCompressor{
		buff: data,
		// 默认配置，来自 alice.py
		rangeRegs: []uint32{0x0, 0x10, 0x50, 0xd0, 0x1d0, 0x3d0, 0xbd0, 0x1bd0},
		codes:     []uint8{0x07, 0x09, 0x0A, 0x0B, 0x0C, 0x0E, 0x0F, 0x13},
		starts:    []uint32{0x0, 0x40, 0x100, 0x300, 0x800, 0x2800, 0x6000, 0x70000},
	}
}

// TranslateBlBlx BL/BLX 指令地址翻译
// 与 unalice.py 中的 untranslate_bl_blx 是反向操作
func (c *AliceCompressor) TranslateBlBlx() {
	ptr := 0
	blCount := 0
	blxCount := 0

	for ptr < len(c.buff)/2-1 {
		if (ptr+1)%32 == 0 {
			ptr++
			continue
		}

		instr := uint16(c.buff[ptr*2]) | (uint16(c.buff[ptr*2+1]) << 8)
		instr2 := uint16(c.buff[ptr*2+2]) | (uint16(c.buff[ptr*2+3]) << 8)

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
				// Python: v10 = 2 * (ptr + ((instr & 0x7ff) << 0x0b) + (instr2 & 0x7ff)) - 0x7ffffffe
				v10 = 2*(ptr+int(uint32(instr&0x7ff)<<0x0b)+int(instr2&0x7ff)) - 0x7ffffffe
			} else {
				// Python: v10 = 2 * (ptr + ((instr & 0x7ff) << 0x0b) + (instr2 & 0x7ff)) + 0x00000002
				v10 = 2*(ptr+int(uint32(instr&0x7ff)<<0x0b)+int(instr2&0x7ff)) + 0x00000002
			}

			// reassemble branch target
			// Python: instr = (v10 >> 0x0c) & 0x7ff | 0xf000
			instr = uint16((v10>>0x0c)&0x7ff) | 0xf000
			// Python: instr2 = (v10 >> 1) & 0x7ff | upbits
			instr2 = uint16((v10>>1)&0x7ff) | upbits

			c.buff[ptr*2] = byte(instr & 0xff)
			c.buff[ptr*2+1] = byte((instr >> 8) & 0xff)
			c.buff[ptr*2+2] = byte(instr2 & 0xff)
			c.buff[ptr*2+3] = byte((instr2 >> 8) & 0xff)

			ptr++
		}
		ptr++
	}

	fmt.Printf("翻译 %d bl 和 %d blx 指令\n", blCount*2, blxCount*2)
}

// GenerateHistogram 生成指令直方图
func (c *AliceCompressor) GenerateHistogram() {
	// 统计频率
	freqMap := make(map[uint16]int)
	numInstr := len(c.buff) / 2
	for i := 0; i < numInstr; i++ {
		instr := binary.LittleEndian.Uint16(c.buff[i*2 : i*2+2])
		freqMap[instr]++
	}

	// 转为列表并排序
	c.histList = make([]HistEntry, 0, len(freqMap))
	for instr, freq := range freqMap {
		c.histList = append(c.histList, HistEntry{Instr: instr, Freq: freq})
	}
	sort.Sort(ByFreqThenInstr(c.histList))

	// 记录排序后的索引
	for i := range c.histList {
		c.histList[i].Index = i
	}
}

// GenerateMagicAndDict 生成 magic 向量和编码字典 (before_encode)
func (c *AliceCompressor) GenerateMagicAndDict() {
	c.magic = make([]byte, 0x10000)
	c.fshist = make(map[uint16]uint32)

	numRanges := len(c.rangeRegs)

	// 处理前 numRanges-1 个范围
	for r := 0; r < numRanges-1; r++ {
		instrNr := uint32(0)
		for i := c.rangeRegs[r]; i < c.rangeRegs[r+1]; i++ {
			if int(i) >= len(c.histList) {
				break
			}
			entry := c.histList[i]
			instrIdx := entry.Instr

			fmt.Printf("0x%02x 0x%04x 0x%08x %d %d\n",
				c.codes[r], instrIdx, instrNr|c.starts[r], entry.Freq, i)

			// Magic
			c.magic[instrIdx] = c.codes[r]
			// Coded value
			c.fshist[instrIdx] = instrNr | c.starts[r]
			instrNr++
		}
	}

	// 处理最后一个范围 (raw 未编码范围)
	offset := numRanges - 1
	for i := c.rangeRegs[offset]; i < uint32(len(c.histList)); i++ {
		entry := c.histList[i]
		instrIdx := entry.Instr

		fmt.Printf("0x%02x 0x%04x 0x%08x %d %d\n",
			c.codes[offset], instrIdx, uint32(instrIdx)|c.starts[offset], entry.Freq, i)

		c.magic[instrIdx] = c.codes[offset]
		c.fshist[instrIdx] = uint32(instrIdx) | c.starts[offset]
	}
}

// LoadMagicAndDict 从外部文件加载 magic 和编码字典
func (c *AliceCompressor) LoadMagicAndDict(magicPath, dictPath string) error {
	magicData, err := os.ReadFile(magicPath)
	if err != nil {
		return fmt.Errorf("读取 magic 文件失败: %v", err)
	}
	if len(magicData) < 0x10000 {
		return fmt.Errorf("magic 文件大小不足: %d < 65536", len(magicData))
	}
	c.magic = magicData[:0x10000]

	dictData, err := os.ReadFile(dictPath)
	if err != nil {
		return fmt.Errorf("读取字典文件失败: %v", err)
	}

	c.fshist = make(map[uint16]uint32)
	for i := 0; i < 0x10000; i++ {
		if i*4+4 > len(dictData) {
			break
		}
		val := binary.LittleEndian.Uint32(dictData[i*4 : i*4+4])
		if val != 0 {
			c.fshist[uint16(i)] = val
		}
	}
	return nil
}

// bitPacker 位打包器
type bitPacker struct {
	buff         []byte
	ptr          int // 当前写入 byte 的索引
	lengthRemain int // 当前 byte 中剩余的可写 bit 数 (0..7, 7 表示还可以写 7 bits)
}

func newBitPacker() *bitPacker {
	return &bitPacker{
		buff:         []byte{0x00},
		ptr:          0,
		lengthRemain: 0x07,
	}
}

// bitPack 递归位打包，对应 alice.py 中的 bitpack 函数
func (bp *bitPacker) bitPack(length int, instr uint32) {
	fmt.Printf("in bitpack 0x%02x 0x%08x\n", length, instr)

	instrPart := uint8(instr & 0xff)
	if length != 0 {
		if length > 8 {
			bp.bitPack(length-8, instr>>8)
			length = 8
		}

		lengthPart := length - bp.lengthRemain - 1
		fmt.Printf("length_part: %d = %d - %d - 1\n", lengthPart, length, bp.lengthRemain)

		if lengthPart < 0 {
			// shift left
			shift := -lengthPart
			fmt.Printf("shifting 0x%02x << %d = 0x%02x\n", instrPart, shift, (instrPart<<uint(shift))&0xff)
			fmt.Printf("%d b %02x | %02x -> %02x\n",
				bp.ptr, bp.buff[bp.ptr], (instrPart<<uint(shift))&0xff,
				(bp.buff[bp.ptr]|(instrPart<<uint(shift))&0xff)&0xff)
			bp.buff[bp.ptr] |= (instrPart << uint(shift)) & 0xff
			fmt.Printf("length_remain: %d = %d - %d\n", bp.lengthRemain-length, bp.lengthRemain, length)
			bp.lengthRemain -= length
		} else if lengthPart == 0 {
			// no shift
			fmt.Printf("no shift 0x%02x\n", instrPart)
			fmt.Printf("%d a %02x | %02x -> %02x\n",
				bp.ptr, bp.buff[bp.ptr], instrPart,
				(bp.buff[bp.ptr]|instrPart)&0xff)
			bp.buff[bp.ptr] |= instrPart
			bp.ptr++
			bp.buff = append(bp.buff, 0x00)
			fmt.Println("bitpack 1st buff.append")
			bp.lengthRemain = 7
			fmt.Println("length_remain: 7")
		} else if lengthPart > 0 {
			// shift right
			fmt.Printf("shifting 0x%02x >> %d = 0x%02x\n", instrPart, lengthPart, (instrPart>>uint(lengthPart))&0xff)
			fmt.Printf("%d c %02x | %02x -> %02x\n",
				bp.ptr, bp.buff[bp.ptr], (instrPart>>uint(lengthPart))&0xff,
				(bp.buff[bp.ptr]|(instrPart>>uint(lengthPart)))&0xff)
			bp.buff[bp.ptr] |= (instrPart >> uint(lengthPart)) & 0xff
			bp.ptr++
			bp.buff = append(bp.buff, 0x00)
			fmt.Println("bitpack 2nd buff.append")
			// shift left into new byte
			leftShift := 8 - lengthPart
			fmt.Printf("shifting 0x%02x << %d = 0x%02x\n", instrPart, leftShift,
				(instrPart<<uint(leftShift))&0xff)
			fmt.Printf("%d d %02x | %02x -> %02x\n",
				bp.ptr, bp.buff[bp.ptr], (instrPart<<uint(leftShift))&0xff,
				(bp.buff[bp.ptr]|(instrPart<<uint(leftShift))&0xff)&0xff)
			bp.buff[bp.ptr] |= (instrPart << uint(leftShift)) & 0xff
			bp.lengthRemain = 7 - lengthPart
			fmt.Printf("length_remain: %d = 7 - %d\n", bp.lengthRemain, lengthPart)
		}
	}
}

// Encode 执行编码
func (c *AliceCompressor) Encode() []byte {
	numInstr := len(c.buff) / 2
	instrs := make([]uint16, numInstr)
	for i := 0; i < numInstr; i++ {
		instrs[i] = binary.LittleEndian.Uint16(c.buff[i*2 : i*2+2])
	}

	bp := newBitPacker()
	count := 0

	for _, instr := range instrs {
		instrIdx := instr
		fmt.Printf("instr_idx %d 0x%04x total %d\n", instrIdx, instrIdx, len(c.fshist))
		bitNum := c.magic[instrIdx]
		finstr := c.fshist[instrIdx]
		fmt.Printf("calling bitpack 0x%02x 0x%08x\n", bitNum, finstr)
		bp.bitPack(int(bitNum), finstr)

		count++
		if count%0x20 == 0 {
			if count%0x40 == 0 {
				fmt.Printf("hit instruction blocksize 0x40 at ptr 0x%08x\n", bp.ptr)
			}
			if count > 0 && bp.lengthRemain != 0x07 {
				bp.lengthRemain = 0x07
				bp.ptr++
				bp.buff = append(bp.buff, 0x00)
				fmt.Println("buff.append")
			}
		}
	}

	return bp.buff
}

// GetBuff 获取当前缓冲
func (c *AliceCompressor) GetBuff() []byte {
	return c.buff
}

// GetMagic 获取 magic 向量
func (c *AliceCompressor) GetMagic() []byte {
	return c.magic
}

// GetBeforeEncode 获取编码前字典 (before_encode.bin)
func (c *AliceCompressor) GetBeforeEncode() []byte {
	result := make([]byte, 0x10000*4)
	for l, v := range c.fshist {
		offset := int(l) * 4
		binary.LittleEndian.PutUint32(result[offset:offset+4], v)
	}
	return result
}

func main() {
	magicFlag := flag.String("magic", "", "外部 magic 文件路径 (可选)")
	dictFlag := flag.String("dict", "", "外部编码字典文件路径 (可选，配合 -magic 使用)")
	outputDirFlag := flag.String("outdir", ".", "输出目录")
	flag.StringVar(outputDirFlag, "d", ".", "输出目录")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "ALICE 压缩段打包工具 (MediaTek 固件)\n\n")
		fmt.Fprintf(os.Stderr, "注意: 此工具是 alice.py 的 Go 移植版，压缩并非 100%% 工作，建议使用官方 ALICE.exe\n\n")
		fmt.Fprintf(os.Stderr, "用法:\n")
		fmt.Fprintf(os.Stderr, "  %s <ALICE.bin> [options]\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "\n选项:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\n输出文件:\n")
		fmt.Fprintf(os.Stderr, "  translated.bin    - BL/BLX 地址翻译后的原始指令\n")
		fmt.Fprintf(os.Stderr, "  magic.bin         - 0x10000 bytes magic 向量\n")
		fmt.Fprintf(os.Stderr, "  before_encode.bin - 编码字典 (0x10000 * 4 bytes)\n")
		fmt.Fprintf(os.Stderr, "  alice_compressed  - 最终压缩输出\n")
		fmt.Fprintf(os.Stderr, "\n示例:\n")
		fmt.Fprintf(os.Stderr, "  %s ALICE.bin\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s ALICE.bin -magic magic.bin -dict before_encode.bin\n", os.Args[0])
	}

	flag.Parse()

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
	fmt.Printf("文件大小: %d bytes\n", len(data))

	comp := NewAliceCompressor(data)

	// 确保输出目录
	outDir := *outputDirFlag
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "错误: 无法创建输出目录: %v\n", err)
		os.Exit(1)
	}

	// 步骤 1: BL/BLX 地址翻译
	fmt.Println("\n步骤 1/4: BL/BLX 地址翻译...")
	comp.TranslateBlBlx()
	translatedPath := filepath.Join(outDir, "translated.bin")
	if err := os.WriteFile(translatedPath, comp.GetBuff(), 0644); err != nil {
		fmt.Fprintf(os.Stderr, "错误: 写入 translated.bin 失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("  已写入: %s (%d bytes)\n", translatedPath, len(comp.GetBuff()))

	// 步骤 2: 生成直方图
	fmt.Println("\n步骤 2/4: 生成指令直方图...")
	comp.GenerateHistogram()
	fmt.Printf("  唯一条目数: %d\n", len(comp.histList))

	// 步骤 3: 生成或加载 magic + dict
	fmt.Println("\n步骤 3/4: 生成 magic 向量和编码字典...")
	if *magicFlag != "" && *dictFlag != "" {
		fmt.Printf("  从外部文件加载: %s, %s\n", *magicFlag, *dictFlag)
		if err := comp.LoadMagicAndDict(*magicFlag, *dictFlag); err != nil {
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
			os.Exit(1)
		}
	} else {
		comp.GenerateMagicAndDict()
	}

	magicPath := filepath.Join(outDir, "magic.bin")
	if err := os.WriteFile(magicPath, comp.GetMagic(), 0644); err != nil {
		fmt.Fprintf(os.Stderr, "错误: 写入 magic.bin 失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("  已写入: %s (%d bytes)\n", magicPath, len(comp.GetMagic()))

	beforeEncodePath := filepath.Join(outDir, "before_encode.bin")
	beforeEncodeData := comp.GetBeforeEncode()
	if err := os.WriteFile(beforeEncodePath, beforeEncodeData, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "错误: 写入 before_encode.bin 失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("  已写入: %s (%d bytes)\n", beforeEncodePath, len(beforeEncodeData))

	// 步骤 4: 位打包编码
	fmt.Println("\n步骤 4/4: 位打包编码...")
	compressed := comp.Encode()
	compressedPath := filepath.Join(outDir, "alice_compressed")
	n, err := func() (int, error) {
		f, err := os.Create(compressedPath)
		if err != nil {
			return 0, err
		}
		defer f.Close()
		return f.Write(compressed)
	}()
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: 写入 alice_compressed 失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("wrote alice_compressed %d bytes\n", n)
	fmt.Printf("  已写入: %s (%d bytes)\n", compressedPath, n)

	fmt.Println("\n完成!")
	fmt.Printf("  原始大小:   %d bytes\n", len(data))
	fmt.Printf("  压缩大小:   %d bytes\n", n)
	if len(data) > 0 {
		fmt.Printf("  压缩比:     %.2fx\n", float64(len(data))/float64(n))
	}
}

package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// ============================================================
// AliceCompressor ALICE 压缩器
// ============================================================

type AliceCompressor struct {
	buff      []byte
	rangeRegs []uint32
	codes     []uint8
	starts    []uint32
	magic     []byte
	fshist    map[uint16]uint32
	histList  []HistEntry
}

type ByFreqThenInstr []HistEntry

func (a ByFreqThenInstr) Len() int      { return len(a) }
func (a ByFreqThenInstr) Swap(i, j int) { a[i], a[j] = a[j], a[i] }
func (a ByFreqThenInstr) Less(i, j int) bool {
	if a[i].Freq != a[j].Freq {
		return a[i].Freq > a[j].Freq
	}
	return a[i].Instr < a[j].Instr
}

func NewAliceCompressor(data []byte) *AliceCompressor {
	return &AliceCompressor{
		buff:      data,
		rangeRegs: []uint32{0x0, 0x10, 0x50, 0xd0, 0x1d0, 0x3d0, 0xbd0, 0x1bd0},
		codes:     []uint8{0x07, 0x09, 0x0A, 0x0B, 0x0C, 0x0E, 0x0F, 0x13},
		starts:    []uint32{0x0, 0x40, 0x100, 0x300, 0x800, 0x2800, 0x6000, 0x70000},
	}
}

func (c *AliceCompressor) TranslateBlBlx() { translateBlBlx(c.buff) }

func (c *AliceCompressor) GenerateHistogram() {
	freqMap := make(map[uint16]int)
	numInstr := len(c.buff) / 2
	for i := 0; i < numInstr; i++ {
		instr := binary.LittleEndian.Uint16(c.buff[i*2 : i*2+2])
		freqMap[instr]++
	}
	c.histList = make([]HistEntry, 0, len(freqMap))
	for instr, freq := range freqMap {
		c.histList = append(c.histList, HistEntry{Instr: instr, Freq: freq})
	}
	sort.Sort(ByFreqThenInstr(c.histList))
	for i := range c.histList {
		c.histList[i].Index = i
	}
}

func (c *AliceCompressor) GenerateMagicAndDict() {
	c.magic = make([]byte, 0x10000)
	c.fshist = make(map[uint16]uint32)
	numRanges := len(c.rangeRegs)
	for r := 0; r < numRanges-1; r++ {
		instrNr := uint32(0)
		for i := c.rangeRegs[r]; i < c.rangeRegs[r+1]; i++ {
			if int(i) >= len(c.histList) {
				break
			}
			entry := c.histList[i]
			c.magic[entry.Instr] = c.codes[r]
			c.fshist[entry.Instr] = instrNr | c.starts[r]
			instrNr++
		}
	}
	offset := numRanges - 1
	for i := c.rangeRegs[offset]; i < uint32(len(c.histList)); i++ {
		entry := c.histList[i]
		c.magic[entry.Instr] = c.codes[offset]
		c.fshist[entry.Instr] = uint32(entry.Instr) | c.starts[offset]
	}
}

func (c *AliceCompressor) LoadMagicAndDict(magicPath, dictPath string) error {
	magicData, err := os.ReadFile(magicPath)
	if err != nil {
		return fmt.Errorf("读取 magic 文件失败: %v", err)
	}
	if len(magicData) < 0x10000 {
		return fmt.Errorf("magic 文件大小不足")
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

func (c *AliceCompressor) Encode() []byte {
	numInstr := len(c.buff) / 2
	instrs := make([]uint16, numInstr)
	for i := 0; i < numInstr; i++ {
		instrs[i] = binary.LittleEndian.Uint16(c.buff[i*2 : i*2+2])
	}
	bp := newBitPacker()
	count := 0
	for _, instr := range instrs {
		bitNum := c.magic[instr]
		finstr := c.fshist[instr]
		bp.bitPack(int(bitNum), finstr)
		count++
		if count%0x20 == 0 {
			if count > 0 && bp.lengthRemain != 0x07 {
				bp.lengthRemain = 0x07
				bp.ptr++
				bp.buff = append(bp.buff, 0x00)
			}
		}
	}
	return bp.buff
}

func (c *AliceCompressor) GetBuff() []byte { return c.buff }
func (c *AliceCompressor) GetMagic() []byte { return c.magic }
func (c *AliceCompressor) GetBeforeEncode() []byte {
	result := make([]byte, 0x10000*4)
	for l, v := range c.fshist {
		offset := int(l) * 4
		binary.LittleEndian.PutUint32(result[offset:offset+4], v)
	}
	return result
}

// ============================================================
// 压缩流程
// ============================================================

func doCompress(inputPath string, data []byte, magicPath, dictPath string, outDir string) {
	comp := NewAliceCompressor(data)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "错误: 无法创建输出目录: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("\n步骤 1/4: BL/BLX 地址翻译...")
	comp.TranslateBlBlx()
	translatedPath := filepath.Join(outDir, "translated.bin")
	if err := os.WriteFile(translatedPath, comp.GetBuff(), 0644); err != nil {
		fmt.Fprintf(os.Stderr, "错误: 写入 translated.bin 失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("  已写入: %s (%d bytes)\n", translatedPath, len(comp.GetBuff()))

	fmt.Println("\n步骤 2/4: 生成指令直方图...")
	comp.GenerateHistogram()
	fmt.Printf("  唯一条目数: %d\n", len(comp.histList))

	fmt.Println("\n步骤 3/4: 生成 magic 向量和编码字典...")
	if magicPath != "" && dictPath != "" {
		if err := comp.LoadMagicAndDict(magicPath, dictPath); err != nil {
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
			os.Exit(1)
		}
	} else {
		comp.GenerateMagicAndDict()
	}
	magicOut := filepath.Join(outDir, "magic.bin")
	if err := os.WriteFile(magicOut, comp.GetMagic(), 0644); err != nil {
		fmt.Fprintf(os.Stderr, "错误: 写入 magic.bin 失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("  已写入: %s (%d bytes)\n", magicOut, len(comp.GetMagic()))

	beforeEncodePath := filepath.Join(outDir, "before_encode.bin")
	beforeEncodeData := comp.GetBeforeEncode()
	if err := os.WriteFile(beforeEncodePath, beforeEncodeData, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "错误: 写入 before_encode.bin 失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("  已写入: %s (%d bytes)\n", beforeEncodePath, len(beforeEncodeData))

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
	fmt.Printf("  已写入: %s (%d bytes)\n", compressedPath, n)
	fmt.Println("\n完成!")
	fmt.Printf("  原始大小:   %d bytes\n", len(data))
	fmt.Printf("  压缩大小:   %d bytes\n", n)
	if len(data) > 0 {
		fmt.Printf("  压缩比:     %.2fx\n", float64(len(data))/float64(n))
	}
}

func defaultCompressOutDir(inputPath string) string {
	return filepath.Join(findProjectRoot(inputPath), "extract_result", "go", "alice_compress")
}

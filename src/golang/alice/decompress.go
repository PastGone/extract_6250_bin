package main

import (
	"encoding/binary"
	"fmt"
)

// ============================================================
// AliceDecompressor ALICE 压缩数据解压器
// ============================================================

type AliceDecompressor struct {
	data       []byte
	offset     int
	version    byte
	base       uint32
	mappingOff uint32
	dictOff    uint32
	ranges     [8]uint16
	headerSize int
	blockSize  uint16

	compressed []byte
	mappings   []MappingEntry
	dictionary []uint16
}

func NewAliceDecompressor(data []byte, offset int) (*AliceDecompressor, error) {
	d := &AliceDecompressor{data: data, offset: offset}
	if err := d.parseHeader(); err != nil {
		return nil, err
	}
	return d, nil
}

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
	d.ranges[7] = 16

	d.headerSize = 40
	if d.version == '1' {
		if len(raw) >= 40 {
			endBytes := raw[36:40]
			if endBytes[0] != 0x00 || endBytes[1] != 0x00 || endBytes[2] != 0xFF || endBytes[3] != 0xFF {
				d.headerSize = 36
			}
		} else {
			d.headerSize = 36
		}
	}

	d.blockSize = 0
	if d.headerSize == 40 {
		d.blockSize = binary.LittleEndian.Uint16(raw[38:40])
	}
	if d.blockSize == 0 {
		d.blockSize = 64
	}

	localMapping := int(d.mappingOff - d.base + uint32(d.headerSize))
	localDict := int(d.dictOff - d.base + uint32(d.headerSize))
	if localMapping > len(raw) || localDict > len(raw) {
		return fmt.Errorf("ALICE 偏移超出数据范围")
	}

	d.compressed = raw[d.headerSize:localMapping]
	mappingRaw := raw[localMapping:localDict]
	dictRaw := raw[localDict:]

	d.mappings = make([]MappingEntry, 0, len(mappingRaw)/4)
	for reads := 0; reads < len(mappingRaw); reads += 4 {
		mapping := binary.LittleEndian.Uint32(mappingRaw[reads : reads+4])
		addr := (mapping - d.base) & 0x00FFFFFF
		length := mapping & 0xFF000000
		if length != 0 {
			length = (((mapping & 0xFF000000) >> 26) + (3*uint32(d.blockSize/2)>>3)) + 1
		}
		d.mappings = append(d.mappings, MappingEntry{Addr: addr, Length: length})
	}

	d.dictionary = make([]uint16, 0, len(dictRaw)/2)
	for reads := 0; reads < len(dictRaw); reads += 2 {
		d.dictionary = append(d.dictionary, binary.LittleEndian.Uint16(dictRaw[reads:reads+2]))
	}
	return nil
}

func (d *AliceDecompressor) Info() string {
	return buildAliceInfo(d.base, d.headerSize, d.blockSize, d.ranges,
		len(d.compressed), len(d.mappings)*4, len(d.mappings), len(d.dictionary)*2,
		len(d.data[d.offset:]))
}

func (d *AliceDecompressor) Decompress(noTranslate bool) ([]byte, error) {
	fmt.Printf("加载压缩的 alice %d bytes\n", len(d.compressed))
	fmt.Println("正在解包 alice...")
	aliceBin, err := d.bitUnpack()
	if err != nil {
		return nil, err
	}
	fmt.Println("完成")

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

func (d *AliceDecompressor) bitUnpack() ([]byte, error) {
	var result []byte
	br := newBitReader(d.compressed)

	starts := make([]int, 8)
	for i := 0; i < 8; i++ {
		starts[i] = i
	}
	prefixes := make([]uint64, 8)
	lengths := make([]int, 8)
	for i := 0; i < 8; i++ {
		prefixes[i] = uint64(starts[i]) << uint(d.ranges[i])
		lengths[i] = int(d.ranges[i]) + 3
	}
	rangeRegsPow := computeRangeRegsPow(d.ranges)

	numBlocks := 0
	bytesWritten := 0
	matchedBlocks := 0
	lastBlock := false
	var lastInstr *uint16

	mappingAddrs := make(map[uint32]bool)
	for _, m := range d.mappings {
		mappingAddrs[m.Addr] = true
	}

	lastMapping := d.mappings[len(d.mappings)-1]
	maxBitPos := int(lastMapping.Addr+lastMapping.Length) * 8

	for br.pos < maxBitPos && br.pos < len(br.data)*8 {
		if d.blockSize != 0 && (bytesWritten%int(d.blockSize)) == 0 {
			if br.pos%8 != 0 {
				br.pos = br.pos + (8 - (br.pos % 8))
			}
			if numBlocks%2 == 0 {
				if mappingAddrs[uint32(br.pos/8)] {
					matchedBlocks++
				}
			}
			numBlocks++
			if float64(numBlocks)/2.0/float64(len(d.mappings)-1) > 0.999 {
				fmt.Println("--- 可能是最后一个块，正在扫描 EOF 签名指令")
				lastBlock = true
			}
		}
		_ = matchedBlocks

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
			if lastBlock && br.countOnesInNext64() < 2 {
				fmt.Println("--- 最后一个块，剩余零位较多 (< 2 of 64)。停止。")
				return result, nil
			}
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
			var originstr uint16
			if s != 0x7 {
				low := 0
				for i := 0; i <= si; i++ {
					low += rangeRegsPow[i]
				}
				instridx := int(instrBits - prefixes[si])
				dictIdx := low + instridx
				if dictIdx >= 0 && dictIdx < len(d.dictionary) {
					originstr = d.dictionary[dictIdx]
				} else {
					originstr = uint16(instrBits & 0xffff)
				}
			} else {
				originstr = uint16(instrBits & 0xffff)
			}
			tmp := originstr
			lastInstr = &tmp
			decomp := make([]byte, 2)
			binary.LittleEndian.PutUint16(decomp, originstr)
			result = append(result, decomp...)
			bytesWritten += 2
			found = true
			break
		}
		if !found {
			br.pos++
		}
	}
	return result, nil
}

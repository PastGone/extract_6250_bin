package main

import (
	"fmt"
	"math"
	"strings"
)

// ============================================================
// 常量
// ============================================================

const (
	alice1Magic = "ALICE_1"
	alice2Magic = "ALICE_2"
)

// MappingEntry 映射表条目
type MappingEntry struct {
	Addr   uint32 // 24-bit 压缩数据地址
	Length uint32 // 块长度
}

// ============================================================
// bitReader — 位读取器 (MSB first)
// ============================================================

type bitReader struct {
	data []byte
	pos  int
}

func newBitReader(data []byte) *bitReader { return &bitReader{data: data, pos: 0} }

func (br *bitReader) readBits(n int) (uint64, error) {
	if n <= 0 {
		return 0, nil
	}
	if br.pos+n > len(br.data)*8 {
		return 0, fmt.Errorf("比特流结束")
	}
	var result uint64
	for i := 0; i < n; i++ {
		byteIdx := br.pos / 8
		bitIdx := 7 - (br.pos % 8)
		bit := (br.data[byteIdx] >> uint(bitIdx)) & 1
		result = (result << 1) | uint64(bit)
		br.pos++
	}
	return result, nil
}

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

// ============================================================
// BL/BLX 地址翻译 (compress 方向)
// ============================================================

func translateBlBlx(buff []byte) {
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
			if (instr2 & 0xf800) == 0xf800 {
				upbits = 0xf800
				blCount++
			} else if (instr2 & 0xf800) == 0xe800 {
				upbits = 0xe800
				blxCount++
			} else {
				ptr++
				continue
			}
			var v10 int
			if instr&0x400 != 0 {
				v10 = 2*(ptr+int(uint32(instr&0x7ff)<<0x0b)+int(instr2&0x7ff)) - 0x7ffffffe
			} else {
				v10 = 2*(ptr+int(uint32(instr&0x7ff)<<0x0b)+int(instr2&0x7ff)) + 0x00000002
			}
			instr = uint16((v10>>0x0c)&0x7ff) | 0xf000
			instr2 = uint16((v10>>1)&0x7ff) | upbits
			buff[ptr*2] = byte(instr & 0xff)
			buff[ptr*2+1] = byte((instr >> 8) & 0xff)
			buff[ptr*2+2] = byte(instr2 & 0xff)
			buff[ptr*2+3] = byte((instr2 >> 8) & 0xff)
			ptr++
		}
		ptr++
	}
	fmt.Printf("翻译 %d bl 和 %d blx 指令\n", blCount*2, blxCount*2)
}

// ============================================================
// BL/BLX 地址反翻译 (decompress 方向)
// ============================================================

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
			if (instr2 & 0xf800) == 0xf800 {
				upbits = 0xf800
				blCount++
			} else if (instr2 & 0xf800) == 0xe800 {
				upbits = 0xe800
				blxCount++
			} else {
				ptr++
				continue
			}
			var v10 int
			if instr&0x400 != 0 {
				highBits := (uint32(instr&0x7ff) << 12)
				lowBits := (uint32(instr2&0x7ff) << 1)
				v10 = int((highBits+lowBits)/2) - (ptr - 1) + 0x7ffffffe
			} else {
				highBits := (uint32(instr&0x7ff) << 12)
				lowBits := (uint32(instr2&0x7ff) << 1)
				v10 = int((highBits+lowBits)/2) - (ptr - 1) - 0x00000002
			}
			instr = uint16((v10>>0x0b)&0x7ff) | 0xf000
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

// ============================================================
// 工具函数
// ============================================================

func findAliceHeader(data []byte) []int {
	var positions []int
	for _, magic := range []string{alice1Magic, alice2Magic} {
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

func buildAliceInfo(base uint32, headerSize int, blockSize uint16, ranges [8]uint16,
	compressedLen, mappingLen, mappingCount, dictLen, totalLen int) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("  文件大小:     %d bytes\n", totalLen))
	sb.WriteString(fmt.Sprintf("  Base:         0x%08x\n", base))
	sb.WriteString(fmt.Sprintf("  头部大小:     %d bytes\n", headerSize))
	sb.WriteString(fmt.Sprintf("  Blocksize:    %d bytes (%d instructions)\n", blockSize, blockSize/2))
	sb.WriteString(fmt.Sprintf("  Range 寄存器: %v\n", ranges))
	sb.WriteString(fmt.Sprintf("  压缩数据:     len %d (%d bytes)\n", compressedLen, compressedLen))
	sb.WriteString(fmt.Sprintf("  映射表:       %d bytes (%d 条)\n", mappingLen, mappingCount))
	sb.WriteString(fmt.Sprintf("  字典表:       %d bytes\n", dictLen))
	return sb.String()
}

// ============================================================
// bitPacker — 位打包器 (compress 用)
// ============================================================

type bitPacker struct {
	buff         []byte
	ptr          int
	lengthRemain int
}

func newBitPacker() *bitPacker {
	return &bitPacker{buff: []byte{0x00}, ptr: 0, lengthRemain: 0x07}
}

func (bp *bitPacker) bitPack(length int, instr uint32) {
	instrPart := uint8(instr & 0xff)
	if length != 0 {
		if length > 8 {
			bp.bitPack(length-8, instr>>8)
			length = 8
		}
		lengthPart := length - bp.lengthRemain - 1
		if lengthPart < 0 {
			shift := -lengthPart
			bp.buff[bp.ptr] |= (instrPart << uint(shift)) & 0xff
			bp.lengthRemain -= length
		} else if lengthPart == 0 {
			bp.buff[bp.ptr] |= instrPart
			bp.ptr++
			bp.buff = append(bp.buff, 0x00)
			bp.lengthRemain = 7
		} else if lengthPart > 0 {
			bp.buff[bp.ptr] |= (instrPart >> uint(lengthPart)) & 0xff
			bp.ptr++
			bp.buff = append(bp.buff, 0x00)
			leftShift := 8 - lengthPart
			bp.buff[bp.ptr] |= (instrPart << uint(leftShift)) & 0xff
			bp.lengthRemain = 7 - lengthPart
		}
	}
}

// HistEntry 直方图条目 (compress 用)
type HistEntry struct {
	Instr uint16
	Freq  int
	Index int
}

// rangeRegsPow 辅助 (decompress 用)
func computeRangeRegsPow(ranges [8]uint16) [8]int {
	var p [8]int
	p[0] = 0
	for i := 1; i < 8; i++ {
		p[i] = int(math.Pow(2, float64(ranges[i-1])))
	}
	return p
}

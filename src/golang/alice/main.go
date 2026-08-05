package main

import (
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ============================================================
// 工具函数 (main 入口用)
// ============================================================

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

func resolveOutputPath(inputPath, subdir, suffix string) string {
	projectRoot := findProjectRoot(inputPath)
	inputBase := filepath.Base(inputPath)
	outDir := filepath.Join(projectRoot, "extract_result", "go", subdir)
	return filepath.Join(outDir, inputBase+suffix)
}

// ============================================================
// 共享入口：默认解压，文件名含 "compress" 或带 -magic/-dict 走压缩
// ============================================================

func main() {
	progName := filepath.Base(os.Args[0])
	isCompress := strings.Contains(progName, "compress")

	if !isCompress {
		for _, a := range os.Args[1:] {
			if a == "-magic" || a == "-dict" || a == "--magic" || a == "--dict" || a == "-d" || a == "-outdir" {
				isCompress = true
				break
			}
		}
	}

	if isCompress {
		// ======= 压缩模式 =======
		magicFlag := flag.String("magic", "", "外部 magic 文件路径")
		dictFlag := flag.String("dict", "", "外部编码字典文件路径")
		outDirFlag := flag.String("outdir", ".", "输出目录")
		flag.StringVar(outDirFlag, "d", ".", "输出目录")
		flag.Usage = func() {
			fmt.Fprintf(os.Stderr, "ALICE 压缩段打包工具 (MediaTek 固件)\n\n")
			fmt.Fprintf(os.Stderr, "注意: 压缩并非 100%% 工作，建议使用官方 ALICE.exe\n\n")
			fmt.Fprintf(os.Stderr, "用法:\n  %s <ALICE.bin>\n\n", os.Args[0])
			flag.PrintDefaults()
		}
		flag.Parse()
		if flag.NArg() < 1 {
			flag.Usage()
			os.Exit(1)
		}
		inputPath := flag.Arg(0)
		data, err := os.ReadFile(inputPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "错误: 无法读取文件 %s: %v\n", inputPath, err)
			os.Exit(1)
		}
		fmt.Printf("输入文件: %s\n", inputPath)
		fmt.Printf("文件大小: %d bytes\n", len(data))
		doCompress(inputPath, data, *magicFlag, *dictFlag, *outDirFlag)

	} else {
		// ======= 解压模式 =======
		offsetFlag := flag.String("offset", "", "ALICE 头部在文件中的偏移")
		autoFlag := flag.Bool("auto", false, "自动搜索 ALICE 头部")
		infoFlag := flag.Bool("info", false, "仅显示 ALICE 段信息, 不解压")
		noTranslateFlag := flag.Bool("t", false, "禁用 BL/BLX 地址反翻译")
		outputFlag := flag.String("output", "", "输出文件路径")
		flag.StringVar(outputFlag, "o", "", "输出文件路径")
		flag.Usage = func() {
			fmt.Fprintf(os.Stderr, "ALICE 压缩段解压工具 (MediaTek 固件)\n\n")
			fmt.Fprintf(os.Stderr, "用法:\n  %s <input.bin> [options]\n\n", os.Args[0])
			flag.PrintDefaults()
		}
		flag.Parse()
		if flag.NArg() < 1 {
			flag.Usage()
			os.Exit(1)
		}
		inputPath := flag.Arg(0)
		data, err := os.ReadFile(inputPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "错误: 无法读取文件 %s: %v\n", inputPath, err)
			os.Exit(1)
		}
		fmt.Printf("输入文件: %s\n", inputPath)
		fmt.Printf("文件大小: %d bytes (%.2f MB)\n", len(data), float64(len(data))/1024/1024)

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
		} else {
			if len(data) < 7 || (string(data[:7]) != alice1Magic && string(data[:7]) != alice2Magic) {
				positions := findAliceHeader(data)
				if len(positions) > 0 {
					offset = positions[0]
					fmt.Printf("自动找到 ALICE 头部: 0x%08X\n", offset)
				} else {
					fmt.Println("输入文件不是 ALICE 格式，尝试压缩模式...")
					doCompress(inputPath, data, "", "", defaultCompressOutDir(inputPath))
					return
				}
			}
		}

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

		outPath := *outputFlag
		if outPath == "" {
			outPath = resolveOutputPath(inputPath, "alice_decompress", ".decompressed")
		}
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "错误: 无法创建输出目录: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(outPath, decompressed, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "错误: 无法写入输出文件 %s: %v\n", outPath, err)
			os.Exit(1)
		}
		fmt.Printf("解压完成!\n  输出文件: %s\n  解压大小: %d bytes (%.2f MB)\n", outPath, len(decompressed), float64(len(decompressed))/1024/1024)
		if len(dec.compressed) > 0 {
			fmt.Printf("  压缩比:   %.2fx\n", float64(len(decompressed))/float64(len(dec.compressed)))
		}
		hash := sha256.Sum256(decompressed)
		fmt.Printf("  SHA256:   %x\n", hash)
		fmt.Printf("  类型:     %s\n", fileTypeDetection(decompressed))
	}
}

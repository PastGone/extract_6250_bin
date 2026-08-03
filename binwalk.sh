#!/bin/bash
# 先定义一个变量，并打印出来检查
OUT_DIR="./extract_result/binwalk"
echo "即将删除: $OUT_DIR"  # 确认显示无误后再执行
sudo rm -rf "$OUT_DIR" 
mkdir -p "$OUT_DIR"
binwalk -eM  -C "$OUT_DIR" AHONG50_11B_PCB01_gprs_MT6250_S00.D27D__11B_W11_32__V0010.bin > "$OUT_DIR"/binwalk.log
echo "binwalk 完成"

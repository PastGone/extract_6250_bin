#!/bin/bash
OUT_DIR="./extract_result/unblob"
echo "即将删除: $OUT_DIR"
sudo rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"          # 去掉 sudo
# 确保当前用户对目录有写权限（实际上 rm 后新建的目录默认就有）
unblob -e "$OUT_DIR" AHONG50_11B_PCB01_gprs_MT6250_S00.D27D__11B_W11_32__V0010.bin > "$OUT_DIR"/unblob.log
echo "unblob 完成"
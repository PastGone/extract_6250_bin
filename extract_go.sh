#!/bin/bash
# ============================================================
# MT6250 固件批量提取脚本 (Go 版)
# ============================================================
# 依次运行 5 个 Go 工具，将所有提取结果统一输出到:
#   extract_result/go/<工具名>/
#
# 工具执行顺序 (存在依赖关系):
#   1. firmware_split       - 分割固件 → 各分区文件
#   2. gfh_sub_partition    - 解析 GFH 子分区
#   3. alice_decompress     - 解压 Extra Section 中的 ALICE 段
#   4. fat12_extract        - 提取 FAT12 文件系统 (system + user)
#   5. rom_resource_extract - 从 ROM 文件系统提取资源文件
# ============================================================

set -e  # 任何命令失败立即退出

# ============================================================
# 路径配置
# ============================================================
PROJECT_ROOT="/home/apollo/文档/古时游戏/extract_bin"
GO_SRC_DIR="$PROJECT_ROOT/src/golang"
RESULT_BASE="$PROJECT_ROOT/extract_result/go"
BIN_DIR="$RESULT_BASE/.bin"   # 编译产物临时目录
FIRMWARE="$PROJECT_ROOT/AHONG50_11B_PCB01_gprs_MT6250_S00.D27D__11B_W11_32__V0010.bin"

# firmware_split 的产物 (后续工具依赖这些文件)
SPLIT_DIR="$RESULT_BASE/firmware_split"
BOOTLOADER_BIN="$SPLIT_DIR/01_bootloader.bin"
MAUI_KERNEL_BIN="$SPLIT_DIR/02_maui_kernel.bin"
ROM_FILESYSTEM_BIN="$SPLIT_DIR/03_rom_filesystem.bin"
EXTRA_SECTION_BIN="$SPLIT_DIR/04_extra_section.bin"
FAT12_SYSTEM_IMG="$SPLIT_DIR/05_fat12_system.img"
FAT12_USER_IMG="$SPLIT_DIR/06_fat12_user.img"

# ============================================================
# 辅助函数
# ============================================================
log() {
    echo -e "\033[1;32m[$(date '+%H:%M:%S')]\033[0m $*"
}

log_warn() {
    echo -e "\033[1;33m[$(date '+%H:%M:%S')]\033[0m $*"
}

log_err() {
    echo -e "\033[1;31m[$(date '+%H:%M:%S')]\033[0m $*" >&2
}

# 运行一个工具，将 stdout+stderr 写入日志文件，同时打印关键信息
# 用法: run_step <步骤名> <日志目录> <命令...>
run_step() {
    local step_name="$1"
    local step_logdir="$2"
    shift 2
    log "▶ [$step_name] 开始"
    mkdir -p "$step_logdir"
    local logfile="$step_logdir/run.log"
    if "$@" > "$logfile" 2>&1; then
        log "✓ [$step_name] 完成 (日志: $logfile)"
    else
        local rc=$?
        log_err "✗ [$step_name] 失败 (exit=$rc, 日志: $logfile)"
        tail -n 30 "$logfile" 2>/dev/null
        return $rc
    fi
}

# ============================================================
# 前置检查
# ============================================================
log "==================== Go 批量提取脚本 ===================="
log "固件文件: $FIRMWARE"

if [[ ! -f "$FIRMWARE" ]]; then
    log_err "固件文件不存在: $FIRMWARE"
    exit 1
fi

if [[ ! -d "$GO_SRC_DIR" ]]; then
    log_err "Go 源码目录不存在: $GO_SRC_DIR"
    exit 1
fi

FW_SIZE=$(stat -c%s "$FIRMWARE")
log "固件大小: $FW_SIZE bytes ($((FW_SIZE / 1024 / 1024)) MB)"
log "结果输出: $RESULT_BASE"
echo ""

# ============================================================
# 清理旧结果 (包括根目录下可能残留的 ./partitions)
# ============================================================
log "清理旧结果目录..."
rm -rf "$RESULT_BASE"
rm -rf "$PROJECT_ROOT/partitions"   # 清理旧版本可能误产生的目录
mkdir -p "$RESULT_BASE"

# ============================================================
# 编译所有 Go 工具
# ============================================================
log "==================== 编译 Go 工具 ===================="
mkdir -p "$BIN_DIR"

# 单文件工具: firmware_split, gfh_sub_partition, fat12_extract, rom_resource_extract
for tool in firmware_split gfh_sub_partition fat12_extract rom_resource_extract; do
    log "编译 $tool..."
    if (cd "$GO_SRC_DIR/$tool" && go build -o "$BIN_DIR/$tool" main.go) 2>&1; then
        log "  ✓ $tool"
    else
        log_err "  ✗ $tool 编译失败"
        exit 1
    fi
done

# 多文件工具: alice (共享入口, 4 文件)
log "编译 alice..."
if (cd "$GO_SRC_DIR/alice" && go build -o "$BIN_DIR/alice" .) 2>&1; then
    log "  ✓ alice"
else
    log_err "  ✗ alice 编译失败"
    exit 1
fi
echo ""

# ============================================================
# 步骤 1: firmware_split - 固件分割
# ============================================================
log "==================== [1/5] 固件分割 ===================="
# 注意: Go flag 包要求 flag 必须在位置参数之前
run_step "firmware_split" "$SPLIT_DIR" \
    "$BIN_DIR/firmware_split" \
        -o "$SPLIT_DIR" \
        "$FIRMWARE"

# 显示分割结果
log "分割产物:"
ls -lh "$SPLIT_DIR"/*.bin "$SPLIT_DIR"/*.img 2>/dev/null | awk '{printf "    %s %s\n", $5, $9}'
echo ""

# ============================================================
# 步骤 2: gfh_sub_partition - GFH 子分区提取
# ============================================================
log "==================== [2/5] GFH 子分区提取 ===================="
GFH_DIR="$RESULT_BASE/gfh_sub_partition"
# gfh_sub_partition 只支持 -output (不支持 -o)
run_step "gfh_sub_partition" "$GFH_DIR" \
    "$BIN_DIR/gfh_sub_partition" \
        -all \
        -output "$GFH_DIR" \
        "$FIRMWARE"
echo ""

# ============================================================
# 步骤 3: alice - ALICE 解压 (合并工具, 默认解压模式)
# ============================================================
log "==================== [3/5] ALICE 解压 ===================="
ALICE_DIR="$RESULT_BASE/alice_decompress"

if [[ -f "$EXTRA_SECTION_BIN" ]]; then
    mkdir -p "$ALICE_DIR"
    ALICE_OUTPUT="$ALICE_DIR/extra_section.decompressed"
    run_step "alice" "$ALICE_DIR" \
        "$BIN_DIR/alice" \
            --auto \
            -o "$ALICE_OUTPUT" \
            "$EXTRA_SECTION_BIN"
else
    log_warn "跳过 ALICE 解压: 缺少 $EXTRA_SECTION_BIN"
fi
echo ""

# ============================================================
# 步骤 4: fat12_extract - FAT12 文件系统提取
# ============================================================
log "==================== [4/5] FAT12 文件系统提取 ===================="

# System Drive
if [[ -f "$FAT12_SYSTEM_IMG" ]]; then
    FAT12_SYS_DIR="$RESULT_BASE/fat12_system"
    # fat12_extract 只支持 -output (不支持 -o)
    run_step "fat12_system" "$FAT12_SYS_DIR" \
        "$BIN_DIR/fat12_extract" \
            -output "$FAT12_SYS_DIR" \
            "$FAT12_SYSTEM_IMG"
else
    log_warn "跳过 FAT12 系统盘: 缺少 $FAT12_SYSTEM_IMG"
fi

# User Drive
if [[ -f "$FAT12_USER_IMG" ]]; then
    FAT12_USR_DIR="$RESULT_BASE/fat12_user"
    run_step "fat12_user" "$FAT12_USR_DIR" \
        "$BIN_DIR/fat12_extract" \
            -output "$FAT12_USR_DIR" \
            "$FAT12_USER_IMG"
else
    log_warn "跳过 FAT12 用户盘: 缺少 $FAT12_USER_IMG"
fi
echo ""

# ============================================================
# 步骤 5: rom_resource_extract - ROM 资源提取
# ============================================================
log "==================== [5/5] ROM 资源提取 ===================="
ROM_DIR="$RESULT_BASE/rom_resources"

if [[ -f "$ROM_FILESYSTEM_BIN" ]]; then
    run_step "rom_resource_extract" "$ROM_DIR" \
        "$BIN_DIR/rom_resource_extract" \
            -o "$ROM_DIR" \
            "$ROM_FILESYSTEM_BIN"
else
    log_warn "跳过 ROM 资源提取: 缺少 $ROM_FILESYSTEM_BIN"
fi
echo ""

# ============================================================
# 清理编译产物
# ============================================================
rm -rf "$BIN_DIR"

# ============================================================
# 汇总报告
# ============================================================
log "==================== 提取完成汇总 ===================="
log "结果目录: $RESULT_BASE"
echo ""
echo "目录结构:"

if command -v tree &>/dev/null; then
    tree -L 2 -h "$RESULT_BASE" 2>/dev/null
else
    find "$RESULT_BASE" -maxdepth 2 | sort | while read -r line; do
        depth=$(echo "$line" | tr -cd '/' | wc -c)
        indent=$((depth * 2))
        name=$(basename "$line")
        printf "%${indent}s%s\n" "" "$name"
    done
fi

echo ""
echo "各目录文件统计:"
printf "    %-25s %8s %8s\n" "目录" "文件数" "大小"
printf "    %-25s %8s %8s\n" "-------------------------" "--------" "--------"
for d in "$RESULT_BASE"/*/; do
    if [[ -d "$d" ]]; then
        name=$(basename "$d")
        count=$(find "$d" -type f | wc -l)
        size=$(du -sh "$d" 2>/dev/null | cut -f1)
        printf "    %-25s %8d %8s\n" "$name" "$count" "$size"
    fi
done

echo ""
log "✓ 全部完成"

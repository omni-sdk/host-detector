// main.go - host-detector 主机入侵快速检测工具
// 日期：2026-07-29
// 版本：1.0.0
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"
)

func main() {
	mode := flag.String("mode", "quick", "检测模式: full/quick")
	outFile := flag.String("outfile", "", "检测结果写入文件")
	noColor := flag.Bool("no-color", false, "关闭颜色输出（纯文本模式）")
	flag.Parse()

	if *mode != "full" && *mode != "quick" {
		fmt.Fprintf(os.Stderr, "Error: mode must be 'full' or 'quick'\n")
		os.Exit(1)
	}

	cfg := DetectConfig{
		Mode:    *mode,
		OutFile: *outFile,
		NoColor: *noColor,
	}

	writer := NewOutputWriter(cfg.OutFile)

	// 信号处理
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		LogInfo("Interrupted, flushing results...")
		writer.Close()
		os.Exit(0)
	}()

	LogInfo("host-detector starting, OS: %s, mode: %s", runtime.GOOS, cfg.Mode)

	// 根据操作系统执行对应检测
	switch runtime.GOOS {
	case "linux":
		RunDetect(cfg, writer)
	case "windows":
		RunDetect(cfg, writer)
	default:
		LogInfo("Unsupported OS: %s", runtime.GOOS)
		os.Exit(1)
	}

	writer.Close()
	LogInfo("Detection finished.")
}
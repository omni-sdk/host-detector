// output.go - 输出模块
// stdout: 风险条目，制表符分隔；stderr: 日志/调试信息
// 日期：2026-07-29
// 版本：1.0.0
package main

import (
	"fmt"
	"os"
	"sync"
)

// OutputWriter 输出控制
type OutputWriter struct {
	mu      sync.Mutex
	outFile *os.File
}

// NewOutputWriter 初始化
func NewOutputWriter(outFilePath string) *OutputWriter {
	ow := &OutputWriter{}
	if outFilePath != "" {
		f, err := os.Create(outFilePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: cannot create output file %s: %v\n", outFilePath, err)
			return ow
		}
		ow.outFile = f
	}
	return ow
}

// WriteRisk 写入风险条目到stdout和文件
func (ow *OutputWriter) WriteRisk(item RiskItem) {
	ow.mu.Lock()
	defer ow.mu.Unlock()
	line := fmt.Sprintf("%s\t%s\t%s\t%s", item.Level, item.Type, item.Detail, item.Source)
	fmt.Println(line)
	if ow.outFile != nil {
		fmt.Fprintln(ow.outFile, line)
	}
}

// Close 关闭输出文件
func (ow *OutputWriter) Close() {
	if ow.outFile != nil {
		ow.outFile.Close()
	}
}

// LogInfo 日志信息输出到stderr
func LogInfo(format string, a ...interface{}) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
}
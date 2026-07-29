// config.go - 配置与数据结构定义
// 日期：2026-07-29
// 版本：1.0.0
package main

// RiskLevel 风险等级
type RiskLevel string

const (
	RiskHigh   RiskLevel = "高危"
	RiskMedium RiskLevel = "中危"
	RiskLow    RiskLevel = "低危"
)

// RiskItem 风险条目
type RiskItem struct {
	Level  RiskLevel
	Type   string
	Detail string
	Source string // 来源IP/进程名称
}

// DetectConfig 检测配置
type DetectConfig struct {
	Mode    string // full / quick
	OutFile string
	NoColor bool
}
// detect_common.go - 跨平台通用检测逻辑
// 日期：2026-07-29
// 版本：1.0.0
package main

import (
	"strings"
)

// isPrivateIP 判断是否为私有IP或回环地址
func isPrivateIP(ip string) bool {
	privatePrefixes := []string{"10.", "172.16.", "192.168.", "127.", "0."}
	for _, p := range privatePrefixes {
		if strings.HasPrefix(ip, p) {
			return true
		}
	}
	// 检查 "::1" 或 "127.0.0.1"
	if ip == "::1" || ip == "127.0.0.1" {
		return true
	}
	return false
}

// checkPortScanning 检查本机是否在短时间内大量访问不同目标端口（简易肉鸡扫描行为）
func checkPortScanning(conns []string, writer *OutputWriter) {
	targetPorts := make(map[string]int)
	localIPs := getLocalIPs()

	for _, line := range conns {
		parts := strings.Fields(line)
		if len(parts) < 3 {
			continue
		}
		// 典型netstat输出: Proto Local Address Foreign Address State
		if strings.HasPrefix(line, "TCP") || strings.HasPrefix(line, "UDP") || strings.HasPrefix(line, "tcp") || strings.HasPrefix(line, "udp") {
			localAddr := parts[1]
			foreignAddr := parts[2]
			// 只关注向外连接（本地地址为本机IP）
			isLocal := false
			for _, ip := range localIPs {
				if strings.Contains(localAddr, ip) {
					isLocal = true
					break
				}
			}
			if !isLocal {
				continue
			}
			// 提取目标端口
			lastColon := strings.LastIndex(foreignAddr, ":")
			if lastColon != -1 {
				port := foreignAddr[lastColon+1:]
				targetPorts[port]++
			}
		}
	}
	// 阈值：端口种类超过30个认为可疑
	if len(targetPorts) > 30 {
		writer.WriteRisk(RiskItem{
			Level:  RiskMedium,
			Type:   "端口扫描行为",
			Detail: "本机对外大量连接不同端口，疑似肉鸡扫描",
			Source: "netstat",
		})
	}
}

// getLocalIPs 获取本机IP列表（简化，只取常见局域网段）
func getLocalIPs() []string {
	return []string{"192.168.", "10.", "172.16.", "127.0.0.1", "0.0.0.0"}
}
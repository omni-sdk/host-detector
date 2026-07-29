// detect_windows.go - Windows平台检测模块
// 日期：2026-07-29
// 版本：1.0.0
// +build windows

package main

import (
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

// RunDetect 执行Windows环境下的所有检测
func RunDetect(cfg DetectConfig, writer *OutputWriter) {
	LogInfo("Running Windows detection modules...")
	RunWindowsDetect(cfg, writer)
}

func RunWindowsDetect(cfg DetectConfig, writer *OutputWriter) {
	// 1. 登录行为检测
	detectWindowsLogin(writer)
	// 2. 网络连接检测
	detectWindowsNetwork(writer)
	// 3. 进程检测
	detectWindowsProcess(writer)
	// 4. 账号检测
	detectWindowsAccounts(writer)
	// 5. 计划任务检测
	detectWindowsScheduledTasks(writer)
	// 6. 端口扫描行为
	conns := getWindowsNetstat()
	checkPortScanning(conns, writer)
}

func detectWindowsLogin(writer *OutputWriter) {
	cmd := exec.Command("wevtutil", "qe", "Security", "/c:100", "/rd:true", "/f:text", "/q:*[System[(EventID=4625)]]")
	out, err := cmd.Output()
	if err != nil {
		LogInfo("Cannot query Security log (maybe need Administrator): %v", err)
		return
	}
	text := string(out)
	re := regexp.MustCompile(`源网络地址:\s+(\S+)`)
	matches := re.FindAllStringSubmatch(text, -1)
	failCount := make(map[string]int)
	for _, m := range matches {
		if len(m) > 1 {
			ip := m[1]
			if ip != "-" && ip != "" {
				failCount[ip]++
			}
		}
	}
	for ip, count := range failCount {
		if count >= 5 {
			writer.WriteRisk(RiskItem{
				Level:  RiskMedium,
				Type:   "RDP/SSH暴力破解",
				Detail: fmt.Sprintf("IP %s 产生%d次登录失败(事件4625)", ip, count),
				Source: ip,
			})
		}
	}
}

func detectWindowsNetwork(writer *OutputWriter) {
	conns := getWindowsNetstat()
	for _, line := range conns {
		parts := strings.Fields(line)
		if len(parts) < 3 {
			continue
		}
		if parts[0] == "TCP" {
			state := ""
			if len(parts) >= 4 {
				state = parts[3]
			}
			if state == "ESTABLISHED" {
				foreign := parts[2]
				lastColon := strings.LastIndex(foreign, ":")
				if lastColon == -1 {
					continue
				}
				ip := foreign[:lastColon]
				if !isPrivateIP(ip) && ip != "0.0.0.0" {
					writer.WriteRisk(RiskItem{
						Level:  RiskHigh,
						Type:   "异常外联",
						Detail: fmt.Sprintf("未知进程外联公网IP: %s", ip),
						Source: ip,
					})
				}
			}
		}
	}
}

func getWindowsNetstat() []string {
	out, err := exec.Command("netstat", "-ano").Output()
	if err != nil {
		LogInfo("Error running netstat: %v", err)
		return nil
	}
	return strings.Split(string(out), "\r\n")
}

func detectWindowsProcess(writer *OutputWriter) {
	out, err := exec.Command("tasklist", "/fo", "csv", "/nh").Output()
	if err != nil {
		LogInfo("Error running tasklist: %v", err)
		return
	}
	lines := strings.Split(string(out), "\r\n")
	mineNames := []string{"minerd", "xmrig", "cpuminer", "ethminer"}
	for _, line := range lines {
		for _, name := range mineNames {
			if strings.Contains(strings.ToLower(line), name) {
				fields := strings.Split(line, ",")
				if len(fields) >= 2 {
					procName := strings.Trim(fields[0], "\"")
					pid := strings.Trim(fields[1], "\"")
					writer.WriteRisk(RiskItem{
						Level:  RiskHigh,
						Type:   "可疑挖矿进程",
						Detail: fmt.Sprintf("进程 %s (PID %s) 匹配挖矿特征", procName, pid),
						Source: procName,
					})
				}
				break
			}
		}
	}
}

func detectWindowsAccounts(writer *OutputWriter) {
	out, err := exec.Command("net", "localgroup", "administrators").Output()
	if err != nil {
		LogInfo("Error querying local administrators: %v", err)
		return
	}
	lines := strings.Split(string(out), "\r\n")
	inMembers := false
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "---") {
			inMembers = true
			continue
		}
		// 跳过命令行提示信息
		if strings.Contains(line, "命令成功完成") || strings.Contains(line, "successfully") {
			continue
		}
		// 跳过空行和非成员行
		if !inMembers || line == "" {
			continue
		}
		// 排除已知内置账号
		if !strings.EqualFold(line, "Administrator") && !strings.EqualFold(line, "管理员") {
			writer.WriteRisk(RiskItem{
				Level:  RiskHigh,
				Type:   "未知管理员账号",
				Detail: fmt.Sprintf("本地管理员组成员: %s", line),
				Source: line,
			})
		}
	}
}

func detectWindowsScheduledTasks(writer *OutputWriter) {
	out, err := exec.Command("schtasks", "/query", "/fo", "list", "/v").Output()
	if err != nil {
		LogInfo("Error querying scheduled tasks: %v", err)
		return
	}
	text := string(out)
	suspicious := []string{"wget", "curl", "powershell -enc", "IEX", "cmd /c"}
	for _, pat := range suspicious {
		if strings.Contains(strings.ToLower(text), strings.ToLower(pat)) {
			writer.WriteRisk(RiskItem{
				Level:  RiskMedium,
				Type:   "可疑计划任务",
				Detail: fmt.Sprintf("计划任务中包含可疑命令特征: %s", pat),
				Source: "schtasks",
			})
			break
		}
	}
}
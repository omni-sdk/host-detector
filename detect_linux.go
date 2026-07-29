// detect_linux.go - Linux平台检测模块
// 日期：2026-07-29
// 版本：1.0.0
// +build linux

package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

// RunDetect 执行Linux环境下的所有检测
func RunDetect(cfg DetectConfig, writer *OutputWriter) {
	LogInfo("Running Linux detection modules...")
	RunLinuxDetect(cfg, writer)
}

func RunLinuxDetect(cfg DetectConfig, writer *OutputWriter) {
	// 1. 登录行为检测
	detectLinuxLogin(writer)
	// 2. 网络连接检测
	detectLinuxNetwork(writer)
	// 3. 进程检测
	detectLinuxProcess(writer)
	// 4. 账号检测
	detectLinuxAccounts(writer)
	// 5. 计划任务检测
	detectLinuxCron(writer)
	// 6. 端口扫描行为
	conns := getLinuxNetstat()
	checkPortScanning(conns, writer)
}

func detectLinuxLogin(writer *OutputWriter) {
	logFiles := []string{"/var/log/auth.log", "/var/log/secure"}
	for _, f := range logFiles {
		file, err := os.Open(f)
		if err != nil {
			continue
		}
		defer file.Close()
		scanner := bufio.NewScanner(file)
		failIPs := make(map[string]int)
		re := regexp.MustCompile(`Failed password for .* from ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)`)
		for scanner.Scan() {
			line := scanner.Text()
			matches := re.FindStringSubmatch(line)
			if len(matches) > 1 {
				ip := matches[1]
				failIPs[ip]++
			}
		}
		for ip, count := range failIPs {
			if count >= 10 {
				writer.WriteRisk(RiskItem{
					Level:  RiskMedium,
					Type:   "SSH暴力破解",
					Detail: fmt.Sprintf("%s 产生%d次失败密码尝试", ip, count),
					Source: ip,
				})
			}
		}
	}
}

func detectLinuxNetwork(writer *OutputWriter) {
	conns := getLinuxNetstat()
	for _, line := range conns {
		parts := strings.Fields(line)
		if len(parts) < 3 {
			continue
		}
		if parts[0] == "tcp" || parts[0] == "tcp6" {
			state := ""
			if len(parts) >= 5 {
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
						Detail: fmt.Sprintf("进程未知：与公网IP %s 保持连接", ip),
						Source: ip,
					})
				}
			}
		}
	}
}

func getLinuxNetstat() []string {
	out, err := exec.Command("netstat", "-tunap").Output()
	if err != nil {
		LogInfo("Error running netstat: %v", err)
		return nil
	}
	return strings.Split(string(out), "\n")
}

func detectLinuxProcess(writer *OutputWriter) {
	out, err := exec.Command("ps", "aux").Output()
	if err != nil {
		LogInfo("Error running ps: %v", err)
		return
	}
	lines := strings.Split(string(out), "\n")
	mineNames := []string{"minerd", "xmrig", "cpuminer", "ethminer"}
	for _, line := range lines {
		for _, name := range mineNames {
			if strings.Contains(line, name) {
				fields := strings.Fields(line)
				pid := ""
				cmd := ""
				if len(fields) >= 11 {
					pid = fields[1]
					cmd = strings.Join(fields[10:], " ")
				}
				writer.WriteRisk(RiskItem{
					Level:  RiskHigh,
					Type:   "可疑挖矿进程",
					Detail: fmt.Sprintf("进程 %s(%s) 命令行: %s", name, pid, cmd),
					Source: name,
				})
				break
			}
		}
	}
}

func detectLinuxAccounts(writer *OutputWriter) {
	file, err := os.Open("/etc/passwd")
	if err != nil {
		LogInfo("Cannot read /etc/passwd: %v", err)
		return
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Split(line, ":")
		if len(fields) >= 3 && fields[2] == "0" && fields[0] != "root" {
			writer.WriteRisk(RiskItem{
				Level:  RiskHigh,
				Type:   "特权账号",
				Detail: fmt.Sprintf("账号 %s 具有root权限(UID 0)", fields[0]),
				Source: fields[0],
			})
		}
	}
}

func detectLinuxCron(writer *OutputWriter) {
	out, err := exec.Command("crontab", "-l").Output()
	if err != nil {
		return
	}
	lines := strings.Split(string(out), "\n")
	suspicious := []string{"wget", "curl", "bash -i", "nc ", "python -c"}
	for _, line := range lines {
		for _, pat := range suspicious {
			if strings.Contains(line, pat) {
				writer.WriteRisk(RiskItem{
					Level:  RiskMedium,
					Type:   "可疑计划任务",
					Detail: fmt.Sprintf("crontab条目: %s", line),
					Source: "crontab",
				})
				break
			}
		}
	}
}
# host-detector v1.0.0

主机入侵快速检测工具，支持 Linux 和 Windows 双平台，一键巡查登录日志、网络连接、进程、账号、计划任务，识别常见入侵迹象。

## 编译

```bash
cd host-detector
go mod init host-detector
go build -o host-detector .
```

如需交叉编译静态二进制：

```bash
# Linux AMD64
GOOS=linux GOARCH=amd64 go build -o host-detector-linux .

# Windows AMD64
GOOS=windows GOARCH=amd64 go build -o host-detector.exe .
```

## 使用

```bash
# 快速检测（默认）
./host-detector

# 全量检测
./host-detector -mode full

# 结果写入文件
./host-detector -outfile result.txt

# 关闭颜色（默认纯文本无颜色，-no-color 可选）
./host-detector -no-color
```

## 检测模块

- 登录行为检测（暴力破解识别）
- 异常网络连接检测（外联公网IP、内网扫描）
- 可疑进程检测（挖矿木马特征）
- 账号巡检（特权账号/未知管理员）
- 计划任务/自启动项巡检
- 简易端口扫描行为识别

## 输出

stdout：制表符分隔的风险条目
示例：
```
高危	异常外联	进程未知：与公网IP 185.xxx.xxx.xxx保持连接	185.xxx.xxx.xxx
中危	SSH暴力破解	113.xx.xx.xx 产生26次失败密码尝试	113.xx.xx.xx
```

所有日志信息输出到 stderr。

## 注意事项

- 部分检测需要管理员/root权限才能获取完整信息。
- 工具仅读取本机信息，不向外发送数据。
- 基础版本只做行为特征检测，不包含病毒查杀。


## 法律声明
本工具仅用于个人网络安全研究和授权的渗透测试，严禁用于任何违法犯罪活动。使用者需遵守所在国家/地区的法律法规，并自行承担所有责任。
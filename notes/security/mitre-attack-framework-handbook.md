# MITRE ATT&CK 实战手册：从知识库到落地防御

MITRE ATT&CK 是基于现实观察整理的对手行为知识库：Tactic 表示攻击者目标，Technique/Sub-technique 表示实现方法，Procedure 表示具体组织或软件的实际用法。Technique ID 是情报、检测、演练和复盘的共同语言，但映射 ID 不代表已经检测或阻断。

## 与其他框架配合

| 框架 | 作用 | 与 ATT&CK 的配合 |
| --- | --- | --- |
| Cyber Kill Chain | 高层攻击阶段 | ATT&CK 补充行为颗粒度 |
| Diamond Model | 分析对手、能力、设施、受害者关系 | ATT&CK 标注其中行为 |
| NIST CSF | 治理和管理安全能力 | ATT&CK 驱动场景与验证 |
| D3FEND | 描述防御技术 | 从攻击技术映射到防御方法 |

## Enterprise 的 14 类战术

| 战术 | 关注点与常用遥测 | Technique 示例 |
| --- | --- | --- |
| Reconnaissance | 外部资产、DNS、品牌和暴露面 | T1595 Active Scanning |
| Resource Development | 域名、账号与攻击设施 | T1583 Acquire Infrastructure |
| Initial Access | 邮件、代理、WAF、身份日志 | T1566 Phishing |
| Execution | 进程、命令行、脚本日志 | T1059 Command and Scripting Interpreter |
| Persistence | 服务、计划任务、启动项、云配置 | T1053 Scheduled Task/Job |
| Privilege Escalation | 进程、内核、身份和 sudo 日志 | T1068 Exploitation for Privilege Escalation |
| Defense Evasion | 安全产品、文件和策略变更 | T1070 Indicator Removal |
| Credential Access | 身份、LSASS 与防护告警 | T1003 OS Credential Dumping |
| Discovery | 进程、目录、云审计和网络查询 | T1087 Account Discovery |
| Lateral Movement | 认证、RDP/SMB/SSH、东西向流量 | T1021 Remote Services |
| Collection | 文件、邮件、数据库和 SaaS 审计 | T1114 Email Collection |
| Command and Control | DNS、代理、流量和 TLS 元数据 | T1071 Application Layer Protocol |
| Exfiltration | DLP、代理、云存储和流量 | T1041 Exfiltration Over C2 Channel |
| Impact | 文件、备份、虚拟化和业务监控 | T1486 Data Encrypted for Impact |

技术和数据组件会随版本更新，应以 ATT&CK 官网为准。Mobile 聚焦移动设备和平台权限；ICS 更强调可用性、过程安全和物理影响；ATLAS 面向 AI/ML 对手行为，可与 ATT&CK 描述复合攻击路径。

## 四步落地法

### 1. 威胁建模

确定关键业务、数据、身份和信任边界；结合行业情报列出可信攻击路径；映射 ATT&CK 后按可能性、业务影响和现有缺口排序。产物应是“场景—技术—资产—遥测—负责人”表，而非只有热力图。

### 2. 检测工程

每条检测写清假设、Technique ID、日志源、查询逻辑、阈值、已知误报、调查步骤和响应动作。Sigma 适合表达可移植规则，但上线前必须适配本地字段和基线。

```yaml
title: Suspicious PowerShell Encoded Command
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains: '-enc'
  condition: selection
tags: [attack.execution, attack.t1059.001]
```

编码参数有合法用途，应结合父进程、用户、脚本块、网络连接和资产角色降噪。

### 3. 对抗验证

Atomic Red Team 适合单项技术验证；CALDERA 适合编排授权环境中的多步行为；Vectr 等平台用于记录用例、证据和结果。验证前明确授权范围、停止条件、测试账号与恢复方案，生产环境避免破坏性动作。

### 4. 度量与改进

衡量场景覆盖率、遥测可用率、测试/检测/响应成功率、误报、MTTD、MTTR、上次验证时间与责任人。覆盖状态可分为：无遥测、已有遥测、已有规则、已验证、已自动响应。

## 常见误区与执行清单

- 不要为追求覆盖率贴标签却不验证行为与数据，也不要把软件名称等同于 Technique。
- 不要只关注终端而忽略身份、云控制面、SaaS 和网络；不要仅依据 Technique ID 自动阻断。
- 先选择 3—5 个关键场景，确认遥测，建立规则和调查手册，再用安全原子测试验证。
- 每次 ATT&CK 版本升级时复核映射。

## 参考入口


# ETH Solidity 危险函数检测工具

[![Python Version](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT) [![Slither](https://img.shields.io/badge/Slither-0.9.6-green.svg)](https://github.com/crytic/slither)

一个轻量级 Python 脚本，用于快速审计 ETH (Ethereum) Solidity 智能合约的安全性。它扫描反编译或源代码，识别常见 rug pull 模式，如交易锁、无限授权和未放弃的 owner 权限。结合关键词匹配和 Slither 静态分析，生成结构化报告，包含风险等级和实用建议。

> **为什么用这个工具？** 在 ETH meme 和 DeFi 代币的动态世界中，一个快速的“危险合约检测器”能帮你避开貔貅盘。完美用于 DYOR，在 10x 机会前先查查！

## 🚀 核心功能

### 🔴 高风险检测
- **自毁函数**：检测 `selfdestruct` 风险，防止 Rug Pull。
- **无限授权**：识别 `type(uint).max` 授权，避免资产被转走。
- **所有者铸造**：检测恶意增发代币行为。

### 🟡 中风险检测
- **交易开关**：识别可关闭交易的权限风险。
- **恶意放弃所有权**：检测虚假的 `renounceOwnership` 实现。
- **高税率机制**：检测过高的交易税率 (>10%)。
- **严格交易限制**：识别过低的交易量限制 (<5%)。

### 技术特点
- 📝 **纯静态分析**：无需部署合约。
- 🔍 **基于正则表达式的模式匹配**：高效检测混淆代码。
- 📊 **风险分级**（高/中/低）：优先处理关键问题。
- 🎯 **针对 Memecoin 和 DeFi 项目特殊检测**：优化高风险代币场景。
- 📋 **详细的审计报告输出**：结构化总结，便于分享和跟进。

## 📦 安装
确保 Python 3.8+ 已安装。

### 依赖安装
```bash
pip install slither-analyzer==0.9.6 web3 requests
```

### Solidity 编译器（Slither 用）
```bash
pip install solc-select
solc-select install 0.8.0
solc-select use 0.8.0
```

## 🚀 快速开始
1. 创建文件夹（e.g., `eth-audit`）。
2. 将脚本保存为 `eth-auditor.py`。
3. 创建 `target.txt`，粘贴 Solidity 源代码（e.g., 反编译合约）。
4. 运行：
   ```bash
   python eth-auditor.py
   ```

### 示例输出
```
初始化审计工具...
成功读取源代码，长度: 12259 字符
开始智能合约安全审计...
==================================================
开始模式扫描...
分析所有权控制...
分析税务机制...
分析转账限制...
分析授权机制...
==================================================
智能合约安全审计报告
==================================================
 高风险问题: 1 个
  1. unlimited_approval
     危害: 无限授权: 合约可能获得无限代币操作权限
     位置: 字符 11562
     代码: type(uint).max

 中风险问题: 1 个
  1. strict_tx_limit
     危害: 严格的交易量限制: 仅允许总供应量的 2.00%

 低风险问题: 0 个
 发现 1 个高风险问题，建议谨慎投资！

审计完成！共发现 2 个问题
```

## ⚠️ 局限性
- 针对反编译代码优化；在混淆合约上可能有假阳性。
- Slither 可能跳过不可编译代码（fallback 到关键词检测）。
- 完整审计需结合手动审查、RugDoc 或 TokenSniffer。

## 🤝 贡献
- Fork 仓库，创建分支（`git checkout -b feature/AmazingFeature`）。
- 提交变更（`git commit -m 'Add some AmazingFeature'`）。
- 推送分支（`git push origin feature/AmazingFeature`）。
- 开启 Pull Request！

## 📄 许可证
本项目采用 MIT 许可证 - 详见 [LICENSE](LICENSE) 文件。

---

**用 ❤️ 为 Web3 安全而建。DYOR 永远！**  
[GitHub 仓库](https://github.com/Flutedsi/BSC-chain-Solidity-contract-dangerous-function-detection-tool)
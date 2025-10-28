import re
import os
import logging
import sys
from typing import List, Dict

#配置日志
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

#危险函数/模式（ETH/BSC 通用）
DANGER_PATTERNS = {
    'selfdestruct': {
        'pattern': r'selfdestruct\s*\(\s*payable\s*\(\s*[^)]+\)\s*\)',
        'string_match': r'selfdestruct',
        'level': '高',
        'harm': 'Rug Pull: Owner can destroy contract and drain funds.'
    },
    'unlimited_approve': {
        'pattern': r'approve\s*\(\s*[^,]+,\s*type\s*\(\s*uint256\s*\)\.max\s*\)',
        'string_match': r'uint256\.max',
        'level': '高',
        'harm': 'Unlimited Approval: Infinite spending risk.'
    },
    'owner_mint': {
        'pattern': r'_mint\s*\(\s*msg\.sender\s*,\s*[^)]+\)\s*',
        'string_match': r'_mint\s*\(\s*msg\.sender',
        'level': '高',
        'harm': 'Unlimited Mint: Supply dilution attack.'
    },
    'mode_switch': {
        'pattern': r'setMode|tradingEnabled|transferRestricted\s*\(\s*[^)]+\)\s*',
        'string_match': r'Transfer is restricted|Invalid transfer|unresolved_c5c03af3',
        'level': '中',
        'harm': 'Trading Lock: Owner can disable transfers, trapping funds.'
    },
    'no_renounce': {
        'pattern': r'renounceOwnership\s*\{\s*\}\s*',
        'string_match': r'renounceOwnership',
        'level': '中',
        'harm': 'Owner Retention: Full control retained.'
    }
}

class ETHContractAuditor:
    def __init__(self, source_file: str = 'target.txt'):
        """从文件读取源码（纯手动）"""
        print("初始化审计工具...")
        if not os.path.exists(source_file):
            print(f"错误: 未找到 {source_file} 文件。请创建 {source_file} 并粘贴合约源代码。")
            sys.exit(1)
        
        with open(source_file, 'r', encoding='utf-8') as f:
            self.source_code = f.read()
        
        self.findings = []
        print(f"成功读取源代码，长度: {len(self.source_code)} 字符")

    def pattern_scan(self) -> List[Dict]:
        """使用正则表达式扫描危险模式"""
        print("开始模式扫描...")
        
        for pattern_name, pattern_info in DANGER_PATTERNS.items():
            #使用字符串匹配进行初步检测
            if re.search(pattern_info['string_match'], self.source_code, re.IGNORECASE):
                #使用精确模式进行确认
                precise_matches = re.finditer(pattern_info['pattern'], self.source_code, re.MULTILINE | re.IGNORECASE)
                
                for match in precise_matches:
                    finding = {
                        'type': pattern_name,
                        'level': pattern_info['level'],
                        'harm': pattern_info['harm'],
                        'match': match.group(),
                        'position': match.start()
                    }
                    self.findings.append(finding)
                    print(f"发现 {pattern_name} - 风险等级: {pattern_info['level']}")
        
        return self.findings

    def analyze_ownership(self):
        """分析所有权相关风险"""
        print("分析所有权控制...")
        
        #检查是否有放弃所有权的功能
        if 'renounceOwnership' in self.source_code:
            #检查 renounceOwnership 是否被重写为空函数
            renounce_pattern = r'function\s+renounceOwnership\s*\(\s*\)\s*[^{]*\{[^}]*\}'
            matches = re.findall(renounce_pattern, self.source_code, re.MULTILINE | re.DOTALL)
            
            for match in matches:
                #检查函数体是否简单（可能是恶意重写）
                lines = match.split('\n')
                non_empty_lines = [line.strip() for line in lines if line.strip() and not line.strip().startswith('//')]
                
                if len(non_empty_lines) <= 3:  #函数体过于简单
                    self.findings.append({
                        'type': 'malicious_renounce',
                        'level': '高',
                        'harm': '恶意放弃所有权: 函数可能被重写为空实现，实际未放弃控制权',
                        'match': match,
                        'position': self.source_code.find(match)
                    })

    def analyze_tax_mechanisms(self):
        """分析税务机制风险"""
        print("分析税务机制...")
        
        #检查高税率
        tax_patterns = [
            (r'_initialBuyTax\s*=\s*(\d+)', '初始买入税'),
            (r'_initialSellTax\s*=\s*(\d+)', '初始卖出税'),
            (r'_finalBuyTax\s*=\s*(\d+)', '最终买入税'),
            (r'_finalSellTax\s*=\s*(\d+)', '最终卖出税')
        ]
        
        for pattern, desc in tax_patterns:
            matches = re.finditer(pattern, self.source_code)
            for match in matches:
                tax_rate = int(match.group(1))
                if tax_rate > 10:  #超过10%的税率视为高风险
                    self.findings.append({
                        'type': 'high_tax',
                        'level': '中',
                        'harm': f'{desc}过高: {tax_rate}%，可能影响正常交易',
                        'match': match.group(),
                        'position': match.start()
                    })

    def analyze_transfer_restrictions(self):
        """分析转账限制"""
        print("分析转账限制...")
        
        #检查最大交易量限制
        max_tx_pattern = r'_maxTxAmount\s*=\s*_tTotal\s*\*\s*(\d+)\s*/\s*(\d+)'
        matches = re.finditer(max_tx_pattern, self.source_code)
        
        for match in matches:
            numerator = int(match.group(1))
            denominator = int(match.group(2))
            percentage = (numerator / denominator) * 100
            
            if percentage < 5:  #限制低于5%视为严格限制
                self.findings.append({
                    'type': 'strict_tx_limit',
                    'level': '中',
                    'harm': f'严格的交易量限制: 仅允许总供应量的 {percentage:.2f}%',
                    'match': match.group(),
                    'position': match.start()
                })

    def analyze_unlimited_approval(self):
        """分析无限授权风险"""
        print("分析授权机制...")
        
        #检查type(uint).max授权模式
        unlimited_patterns = [
            r'type\s*\(\s*uint256\s*\)\.max',
            r'type\s*\(\s*uint\s*\)\.max',
            r'2\*\*\s*256\s*-\s*1',
            r'~uint256\s*\(\s*0\s*\)'
        ]
        
        for pattern in unlimited_patterns:
            matches = re.finditer(pattern, self.source_code, re.IGNORECASE)
            for match in matches:
                self.findings.append({
                    'type': 'unlimited_approval',
                    'level': '高',
                    'harm': '无限授权: 合约可能获得无限代币操作权限',
                    'match': match.group(),
                    'position': match.start()
                })

    def run_audit(self):
        """运行完整审计"""
        print("开始智能合约安全审计...")
        print("=" * 50)
        
        #执行各种分析
        self.pattern_scan()
        self.analyze_ownership()
        self.analyze_tax_mechanisms()
        self.analyze_transfer_restrictions()
        self.analyze_unlimited_approval()
        
        #输出结果
        self.report_findings()
        
        return self.findings

    def report_findings(self):
        """生成审计报告"""
        print("\n" + "=" * 50)
        print("智能合约安全审计报告")
        print("=" * 50)
        
        if not self.findings:
            print("未发现明显安全问题")
            return
        
        #按风险等级分组
        high_risk = [f for f in self.findings if f['level'] == '高']
        medium_risk = [f for f in self.findings if f['level'] == '中']
        low_risk = [f for f in self.findings if f['level'] == '低']
        
        print(f"\n 高风险问题: {len(high_risk)} 个")
        for i, finding in enumerate(high_risk, 1):
            print(f"  {i}. {finding['type']}")
            print(f"     危害: {finding['harm']}")
            print(f"     位置: 字符 {finding['position']}")
            if len(finding['match']) < 100:
                print(f"     代码: {finding['match']}")
            print()
        
        print(f" 中风险问题: {len(medium_risk)} 个")
        for i, finding in enumerate(medium_risk, 1):
            print(f"  {i}. {finding['type']}")
            print(f"     危害: {finding['harm']}")
            print()
        
        print(f" 低风险问题: {len(low_risk)} 个")
        for i, finding in enumerate(low_risk, 1):
            print(f"  {i}. {finding['type']}")
            print(f"     危害: {finding['harm']}")
            print()
        
        # 总体评估
        total_findings = len(self.findings)
        if high_risk:
            print(f" 发现 {len(high_risk)} 个高风险问题，建议谨慎投资！")
        elif medium_risk:
            print(f"  发现 {len(medium_risk)} 个中风险问题，请注意相关风险")
        else:
            print(" 合约相对安全，但仍需注意低风险问题")

def main():
    """主函数"""
    try:
        auditor = ETHContractAuditor('target.txt')
        findings = auditor.run_audit()
        
        print(f"\n审计完成！共发现 {len(findings)} 个问题")
        
    except Exception as e:
        print(f"审计过程中发生错误: {e}")
        logging.error(f"审计错误: {e}", exc_info=True)

if __name__ == "__main__":
    main()
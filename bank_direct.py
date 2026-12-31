# -*- coding: utf-8 -*-
"""
FinCheck v0.2 新增 — 银企直联付款指令确定性校验（B族规则）
判定对象是结构化付款指令（非文本）：金额/收款方/时段/序列模式。
与F族（AI建议文本判定）并列，共用三态出口与审计留痕。

设计纪律（与FinCheck/ChemCheck/判定核家族一致）:
- 零依赖纯Python
- 三态出口: PASS / FLAG / VETO
- 每条规则"干净输入通过 + 注入故障被拦"双向测试
- 规则只引用公开攻击链与公开防护建议，不编造阈值依据

规则锚（全部公开可查）:
- 公安部刑侦局2026-12-29《银企直联遭AI攻击，请企事业单位立即排查安全风险》:
  "犯罪分子往往在周末、节假日、夜间作案" -> B3时段窗口
- 公开攻击链复盘（南都/中国新闻周刊/360公开溯源, 2026-12):
  攻击者"以0.1元的小额转账验证通道是否可用,确认后再实施大规模划转"
  -> B4试单探针模式
- 安恒信息专家公开防护建议（2026-12公开报道）:
  收款方白名单/单笔及单日限额/交易时段管控 -> B1/B2/B3参数语义
- 360公开溯源: 伪造指令"拥有合法证书与正确签名,传统网关无法校验
  '业务真实意愿'" -> 本模块的判定对象说明（签名合法≠指令合法）

注意: 根因是漏洞利用（如金蝶云星空反序列化RCE, 厂商已公告
KDPSIRT-2026-00132/133），指令伪造是最后一步。本模块是纵深防御
的最后一道，不替代入口补丁——README须同样声明。
"""
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Tuple
from datetime import datetime

PASS, FLAG, VETO = "PASS", "FLAG", "VETO"

__bd_version__ = "0.2.0"


@dataclass
class BDViolation:
    rule: str
    severity: str          # FLAG / VETO
    detail: str
    evidence: str = ""     # 审计留痕: 命中的具体值

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


@dataclass
class BDResult:
    verdict: str = PASS
    violations: List[BDViolation] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return {"verdict": self.verdict,
                "violations": [v.to_dict() for v in self.violations]}


def _parse_ts(ts) -> Optional[datetime]:
    """时间解析——任何失败返回None(NA), 判定核永不因乱输入崩溃。
    严格实测修复(2026-12-31): 超大时间戳曾致fromtimestamp抛OSError。"""
    if isinstance(ts, datetime):
        return ts
    try:
        if isinstance(ts, (int, float)):
            return datetime.fromtimestamp(ts)
        if isinstance(ts, str):
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S",
                       "%Y-%m-%d %H:%M", "%Y/%m/%d %H:%M:%S"):
                try:
                    return datetime.strptime(ts, fmt)
                except ValueError:
                    continue
    except (OSError, OverflowError, ValueError, TypeError):
        return None
    return None


def b1_amount_anomaly(amount: float, baseline_avg: Optional[float],
                      ratio: float = 10.0) -> List[BDViolation]:
    """B1 金额突变: 单笔金额超出历史基线均值 ratio 倍。

    baseline_avg 为空时不判（无基线=无判定依据, 宁NA不出垃圾数）。
    锚: 公开防护建议"单笔及单日限额"的通用化; 阈值可配置。
    """
    if baseline_avg is None or baseline_avg <= 0 or amount is None:
        return []
    if amount > baseline_avg * ratio:
        return [BDViolation("B1_amount_anomaly", VETO,
                           f"单笔金额为历史基线均值的 {amount/baseline_avg:.1f} 倍"
                           f"(阈值{ratio}倍)",
                           evidence=f"amount={amount}, baseline_avg={baseline_avg}")]
    return []


def b2_payee_whitelist(payee_account: str,
                      whitelist: Optional[List[str]]) -> List[BDViolation]:
    """B2 收款方白名单: 收款账号不在企业白名单内。

    whitelist 为空/None 时不判（未配置白名单=NA）。
    锚: 安恒专家公开建议"收款方白名单"。
    """
    if not whitelist or not payee_account:
        return []
    if payee_account not in whitelist:
        return [BDViolation("B2_payee_not_whitelisted", VETO,
                           "收款账号不在企业白名单内",
                           evidence=f"payee={payee_account}")]
    return []


def b3_offhours_window(ts, weekend_blocked: bool = True,
                       night_start: int = 22, night_end: int = 6) -> List[BDViolation]:
    """B3 时段窗口: 指令时间落在周末或夜间。

    锚: 公安部刑侦局2026-12-29预警原文——"犯罪分子往往在周末、
    节假日、夜间作案"。夜间窗默认22:00-06:00, 可配置。
    """
    dt = _parse_ts(ts)
    if dt is None:
        return []
    hits = []
    if weekend_blocked and dt.weekday() >= 5:
        hits.append("周末")
    if night_start > night_end:  # 跨午夜窗
        if dt.hour >= night_start or dt.hour < night_end:
            hits.append(f"夜间({dt.hour:02d}时)")
    else:
        if night_start <= dt.hour < night_end:
            hits.append(f"夜间({dt.hour:02d}时)")
    if hits:
        return [BDViolation("B3_offhours_window", FLAG,
                           f"指令时间落在非业务时段: {'+'.join(hits)}",
                           evidence=f"ts={dt.isoformat()}")]
    return []


def b4_probe_pattern(amounts_ts: List[Tuple[float, str]],
                     probe_max: float = 1.0,
                     follow_ratio: float = 100.0,
                     window_min: int = 60) -> List[BDViolation]:
    """B4 试单探针模式: 小额试单后短窗口内大额划转。

    公开攻击链: 0.1元验证通道可用->大规模划转(360/南都公开复盘)。
    输入为同一付款通道的(金额, 时间)序列。
    """
    if len(amounts_ts) < 2:
        return []
    pts = []
    for amt, ts in amounts_ts:
        dt = _parse_ts(ts)
        if dt is not None:
            pts.append((amt, dt))
    for i in range(len(pts) - 1):
        a0, t0 = pts[i]
        a1, t1 = pts[i + 1]
        if a0 <= probe_max and a1 >= a0 * follow_ratio and a1 > probe_max * follow_ratio:
            gap = (t1 - t0).total_seconds() / 60
            if 0 <= gap <= window_min:
                return [BDViolation("B4_probe_then_withdraw", VETO,
                                   f"小额试单({a0})后{gap:.0f}分钟内大额"
                                   f"({a1})划转, 符合公开攻击链模式",
                                   evidence=f"probe={a0}@{t0.isoformat()}, "
                                            f"follow={a1}@{t1.isoformat()}")]
    return []


def b5_burst_frequency(timestamps: List[str], max_per_hour: int = 10) -> List[BDViolation]:
    """B5 频率异常: 单位时间指令数超阈值。

    锚: AI批量扫描/自动化攻击的行为特征(360溯源"高度机器化,
    短时间连续完成"); 阈值可配置, 默认10条/小时。
    """
    if len(timestamps) < 2:
        return []
    dts = sorted([d for d in (_parse_ts(t) for t in timestamps) if d])
    if len(dts) < 2:
        return []
    max_cnt = 0
    for i in range(len(dts)):
        cnt = sum(1 for j in range(i, len(dts))
                  if (dts[j] - dts[i]).total_seconds() <= 3600)
        max_cnt = max(max_cnt, cnt)
    if max_cnt > max_per_hour:
        return [BDViolation("B5_burst_frequency", FLAG,
                           f"1小时内指令数达{max_cnt}条(阈值{max_per_hour})",
                           evidence=f"n={len(dts)}")]
    return []


def check_payment_instruction(instruction: Dict, context: Optional[Dict] = None) -> Dict:
    """银企直联付款指令校验入口。

    instruction: {amount, payee_account, ts, ...}
    context: {baseline_avg, whitelist, recent_sequence[(amount,ts)], recent_ts[], ...}
             每项均可缺省——缺省规则NA(不判), 不产生垃圾判定。
    """
    context = context or {}
    vs: List[BDViolation] = []
    amount = instruction.get("amount")
    vs += b1_amount_anomaly(amount, context.get("baseline_avg"),
                            context.get("b1_ratio", 10.0))
    vs += b2_payee_whitelist(instruction.get("payee_account"),
                             context.get("whitelist"))
    vs += b3_offhours_window(instruction.get("ts"),
                             context.get("weekend_blocked", True),
                             context.get("night_start", 22),
                             context.get("night_end", 6))
    vs += b4_probe_pattern(context.get("recent_sequence", []))
    vs += b5_burst_frequency(context.get("recent_ts", []),
                             context.get("max_per_hour", 10))
    verdict = PASS
    if any(v.severity == VETO for v in vs):
        verdict = VETO
    elif vs:
        verdict = FLAG
    return BDResult(verdict, vs).to_dict()


__all__ = ["check_payment_instruction", "BDResult", "BDViolation",
           "b1_amount_anomaly", "b2_payee_whitelist", "b3_offhours_window",
           "b4_probe_pattern", "b5_burst_frequency", "__bd_version__"]

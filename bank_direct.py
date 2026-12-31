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



# ==================== 排查CLI（v0.2.1：应急排查形态） ====================
# 场景：企业按公安部12-29预警"核查在途交易"——导出付款流水CSV→
#       五规则扫描→可疑指令清单→人工复核/止付/报警。
# NA纪律保持：缺列对应规则不判，报告如实注明。

def scan_csv(csv_path: str, config: Optional[Dict] = None) -> Dict:
    """排查入口：付款流水CSV -> {summary, rows}。
    CSV列（表头，均可缺省——缺省规则NA）: amount, payee_account, ts
    config: baseline_avg, b1_ratio, whitelist(list),
      weekend_blocked, night_start, night_end, max_per_hour
    """
    import csv as _csv
    config = dict(config or {})
    rows, seq_pairs, ts_list = [], [], []
    with open(csv_path, encoding='utf-8-sig') as f:
        for r in _csv.DictReader(f):
            low = {str(k).strip().lower(): (v.strip() if isinstance(v, str) else v)
                   for k, v in r.items() if k}
            amt_raw = low.get('amount')
            try:
                amt = float(amt_raw) if amt_raw not in (None, '') else None
            except (TypeError, ValueError):
                amt = None
            instr = {"amount": amt,
                     "payee_account": low.get('payee_account') or low.get('payee'),
                     "ts": low.get('ts') or low.get('timestamp') or low.get('time')}
            # 行内只判单行属性规则(B1/B2/B3); 序列规则(B4/B5)扫完后按序列归因——
            # 修复(严格实测抓出): B4曾把试单对VETO误挂到后续无关行
            vs = (b1_amount_anomaly(amt, config.get("baseline_avg"),
                                    config.get("b1_ratio", 10.0))
                  + b2_payee_whitelist(instr["payee_account"], config.get("whitelist"))
                  + b3_offhours_window(instr["ts"],
                                       config.get("weekend_blocked", True),
                                       config.get("night_start", 22),
                                       config.get("night_end", 6)))
            rows.append({"raw": {k: v for k, v in r.items() if v},
                         "verdict": PASS, "violations": [],
                         "_vs": vs, "_seq_idx": None})
            if amt is not None and instr["ts"] and _parse_ts(instr["ts"]) is not None:
                rows[-1]["_seq_idx"] = len(seq_pairs)
                seq_pairs.append((amt, instr["ts"]))
                ts_list.append(instr["ts"])
    # B4: 序列级归因——命中的试单对标记到对应两行
    for i in range(len(seq_pairs) - 1):
        pair = [seq_pairs[i], seq_pairs[i + 1]]
        hit = b4_probe_pattern(pair)
        if hit:
            for row in rows:
                if row["_seq_idx"] in (i, i + 1):
                    row["_vs"].append(hit[0])
    # B5: 频率异常为全局属性——命中时给报告级警告, 不误挂单行
    b5_hits = b5_burst_frequency(ts_list, config.get("max_per_hour", 10))
    for row in rows:
        vs = row.pop("_vs"); row.pop("_seq_idx")
        if vs:
            sev = VETO if any(v.severity == VETO for v in vs) else FLAG
            row["verdict"] = sev
            row["violations"] = [f"{v.rule}({v.severity}): {v.detail}" for v in vs]
    n_veto = sum(1 for x in rows if x["verdict"] == VETO)
    n_flag = sum(1 for x in rows if x["verdict"] == FLAG)
    na_rules = []
    if config.get("baseline_avg") is None:
        na_rules.append("B1(金额突变)缺基线未判")
    if not config.get("whitelist"):
        na_rules.append("B2(白名单)未配置未判")
    return {"total": len(rows), "veto": n_veto, "flag": n_flag,
            "pass": len(rows) - n_veto - n_flag,
            "na_rules": na_rules, "rows": rows,
            "b5_global": [f"{v.rule}({v.severity}): {v.detail}" for v in b5_hits]}


def _print_report(scan: Dict, csv_path: str) -> None:
    print("=== 银企直联付款指令排查报告 ===")
    print(f"文件: {csv_path}")
    print(f"总计{scan['total']}笔 | VETO {scan['veto']} | FLAG {scan['flag']} | PASS {scan['pass']}")
    if scan["na_rules"]:
        print("未判规则(NA, 配置后检测更强): " + "; ".join(scan["na_rules"]))
    sus = [x for x in scan["rows"] if x["verdict"] in (VETO, FLAG)]
    if not sus:
        print("无可疑指令。")
    for x in sus:
        print(f"\n[{x['verdict']}] {x['raw']}")
        for v in x["violations"]:
            print(f"    - {v}")
    for w in scan.get("b5_global", []):
        print(f"\n[全局警告] {w} (频率为序列属性, 请结合上方逐笔判定复核)")
    if scan["veto"]:
        print("\n建议(对照公安机关公开提示): 对VETO指令立即联系银行核查在途交易并申请止付；"
              "保留完整操作日志配合调查；必要时拨打110。")


if __name__ == "__main__" and len(__import__('sys').argv) > 1:
    import sys, argparse
    ap = argparse.ArgumentParser(description="银企直联付款指令应急排查（CSV流水五规则扫描）")
    ap.add_argument("csv", help="付款流水CSV（列: amount,payee_account,ts，均可缺省）")
    ap.add_argument("--baseline", type=float, help="历史付款基线均值（启用B1）")
    ap.add_argument("--ratio", type=float, default=10.0)
    ap.add_argument("--whitelist", help="收款账号白名单文件（每行一个账号，启用B2）")
    ap.add_argument("--night-start", type=int, default=22)
    ap.add_argument("--night-end", type=int, default=6)
    ap.add_argument("--max-per-hour", type=int, default=10)
    a = ap.parse_args()
    cfg = {"baseline_avg": a.baseline, "b1_ratio": a.ratio,
           "night_start": a.night_start, "night_end": a.night_end,
           "max_per_hour": a.max_per_hour}
    if a.whitelist:
        cfg["whitelist"] = [l.strip() for l in open(a.whitelist) if l.strip()]
    _print_report(scan_csv(a.csv, cfg), a.csv)

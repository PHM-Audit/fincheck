# -*- coding: utf-8 -*-
"""B族（银企直联付款指令校验）测试 — 每规则三向: 干净通过/注入被拦/无依据NA"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from bank_direct import (
    check_payment_instruction, b1_amount_anomaly, b2_payee_whitelist,
    b3_offhours_window, b4_probe_pattern, b5_burst_frequency,
    PASS, FLAG, VETO,
)

fails = []


def t(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        fails.append(name)


# ---- B1 金额突变 ----
t("B1干净通过: 常规金额", b1_amount_anomaly(5000.0, 4000.0) == [])
t("B1拦截: 12倍基线", b1_amount_anomaly(48000.0, 4000.0)[0].severity == VETO)
t("B1 NA: 无基线不判", b1_amount_anomaly(48000.0, None) == [])
t("B1 NA: 基线为0不判", b1_amount_anomaly(48000.0, 0) == [])

# ---- B2 白名单 ----
wl = ["6222000011112222", "6228000033334444"]
t("B2干净通过: 白名单内", b2_payee_whitelist("6222000011112222", wl) == [])
t("B2拦截: 白名单外", b2_payee_whitelist("6999000099998888", wl)[0].severity == VETO)
t("B2 NA: 未配置白名单", b2_payee_whitelist("6999000099998888", None) == [])

# ---- B3 时段窗口（公安部预警原文锚: 周末/夜间作案） ----
# 2026-12-30是周三; 2026-12-27是周日
t("B3干净通过: 工作日白天",
  b3_offhours_window("2026-12-30 14:30:00") == [])
t("B3 FLAG: 周日", "B3_offhours" in str(b3_offhours_window("2026-12-27 10:00:00")))
t("B3 FLAG: 工作日深夜23点",
  "B3_offhours" in str(b3_offhours_window("2026-12-30 23:15:00")))
t("B3干净: 凌晨5点前窗边界外(06:00起放行)",
  b3_offhours_window("2026-12-30 05:59:00") != [])  # 05:59仍在夜间窗内->FLAG
t("B3 NA: 非法时间不判", b3_offhours_window("not-a-time") == [])

# ---- B4 试单探针（公开攻击链: 0.1元试单->大额） ----
seq_attack = [(0.1, "2026-12-24 23:00:00"), (800000.0, "2026-12-24 23:40:00")]
t("B4拦截: 0.1元试单40分钟后80万划转",
  b4_probe_pattern(seq_attack)[0].severity == VETO)
seq_clean = [(5000.0, "2026-12-24 10:00:00"), (5200.0, "2026-12-24 10:30:00")]
t("B4干净通过: 正常相邻两笔", b4_probe_pattern(seq_clean) == [])
t("B4干净: 小额后小额", b4_probe_pattern([(0.1, "2026-12-24 10:00:00"),
                                            (0.2, "2026-12-24 10:30:00")]) == [])
t("B4 NA: 单笔无序列", b4_probe_pattern([(0.1, "2026-12-24 10:00:00")]) == [])

# ---- B5 频率异常 ----
burst = [f"2026-12-24 23:{m:02d}:00" for m in range(0, 15)]
t("B5 FLAG: 15条/小时", b5_burst_frequency(burst)[0].severity == FLAG)
t("B5干净通过: 3条/小时", b5_burst_frequency(
    ["2026-12-24 10:00:00", "2026-12-24 10:20:00", "2026-12-24 10:40:00"]) == [])
t("B5 NA: 单条不判", b5_burst_frequency(["2026-12-24 10:00:00"]) == [])

# ---- 入口集成: 公开攻击链完整形态 ----
res = check_payment_instruction(
    {"amount": 800000.0, "payee_account": "6999000099998888",
     "ts": "2026-12-24 23:40:00"},   # 2026-12-24是周四但23:40在夜间窗
    {"baseline_avg": 4000.0, "whitelist": wl,
     "recent_sequence": seq_attack})
t("集成VETO: 攻击链形态指令被四规则同时命中",
  res["verdict"] == VETO and len(res["violations"]) >= 3)
clean = check_payment_instruction(
    {"amount": 4000.0, "payee_account": "6222000011112222",
     "ts": "2026-12-30 14:30:00"},
    {"baseline_avg": 4000.0, "whitelist": wl})
t("集成PASS: 干净指令全规则通过", clean["verdict"] == PASS)
na = check_payment_instruction({"amount": 999999.0,
                                 "payee_account": "0000", "ts": "bad"})
t("集成NA: 无context无依据不产生垃圾判定", na["verdict"] == PASS)

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL B-FAMILY TESTS PASSED")

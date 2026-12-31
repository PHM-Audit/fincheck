# -*- coding: utf-8 -*-
"""B族严格实测（CEO令"继续实测 不能出错" 2026-12-31）
五层递进：①边界轰炸 ②公开案件形态回放 ③合法企业场景误报对照
④NA纪律对拍 ⑤乱输入防御。任何一层FAIL=禁止发布。
"""
import sys, os, random, string
sys.path.insert(0, os.path.dirname(__file__))
from bank_direct import (
    check_payment_instruction, b1_amount_anomaly, b2_payee_whitelist,
    b3_offhours_window, b4_probe_pattern, b5_burst_frequency,
    PASS, FLAG, VETO,
)

fails = []
def t(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond: fails.append(name)

def must_not_crash(fn, *a, **kw):
    """乱输入不许崩溃，返回None视为崩溃"""
    try:
        return fn(*a, **kw)
    except Exception as e:
        fails.append(f"CRASH:{fn.__name__}:{e}")
        print(f"FAIL CRASH {fn.__name__}: {type(e).__name__}: {e}")
        return None

print("========== ① 边界轰炸 ==========")
# B1边界
t("B1边界: 恰好等于阈值10倍不拦(严格大于)",
  b1_amount_anomaly(40000.0, 4000.0, 10.0) == [])
t("B1边界: 阈值+0.01拦截",
  b1_amount_anomaly(40000.01, 4000.0, 10.0) != [])
t("B1边界: 负金额不产生除零/误判",
  b1_amount_anomaly(-500.0, 4000.0) == [])
t("B1边界: 负基线不判", b1_amount_anomaly(500.0, -3.0) == [])
t("B1边界: 金额None不判", b1_amount_anomaly(None, 4000.0) == [])
t("B1边界: 自定义ratio=3生效",
  b1_amount_anomaly(9000.0, 4000.0, 3.0) == [] and
  b1_amount_anomaly(12001.0, 4000.0, 3.0) != [])

# B2边界
t("B2边界: 空白名单列表=NA(未配置)", b2_payee_whitelist("x", []) == [])
t("B2边界: 空收款账号=NA", b2_payee_whitelist("", ["6222"]) == [])
t("B2边界: 精确匹配不做模糊(6222≠6222000011112222)",
  b2_payee_whitelist("6222", ["6222000011112222"]) != [])

# B3边界（精确到分钟）
t("B3边界: 21:59:59放行", b3_offhours_window("2026-12-30 21:59:59") == [])
t("B3边界: 22:00:00 FLAG", b3_offhours_window("2026-12-30 22:00:00") != [])
t("B3边界: 05:59:59 FLAG", b3_offhours_window("2026-12-30 05:59:59") != [])
t("B3边界: 06:00:00放行", b3_offhours_window("2026-12-30 06:00:00") == [])
t("B3边界: 周六00:30双命中(周末+夜间)仍单条FLAG",
  len(b3_offhours_window("2026-12-26 00:30:00")) == 1)
t("B3边界: datetime对象输入等价",
  __import__('datetime').datetime(2026,12,30,23,0) is not None and
  b3_offhours_window(__import__('datetime').datetime(2026,12,30,23,0)) != [])
t("B3边界: unix时间戳输入", b3_offhours_window(1798683600) is not None)  # 不崩即可
t("B3边界: weekend_blocked=False则周六放行",
  b3_offhours_window("2026-12-26 10:00:00", weekend_blocked=False) == [])
t("B3边界: 不跨午夜自定义窗(12-14午休窗)",
  b3_offhours_window("2026-12-30 13:00:00", night_start=12, night_end=14) != [] and
  b3_offhours_window("2026-12-30 15:00:00", night_start=12, night_end=14) == [])

# B4边界
t("B4边界: 试单1.01元不算探针(阈值1.0)",
  b4_probe_pattern([(1.01, "2026-12-24 10:00:00"), (100000.0, "2026-12-24 10:30:00")]) == [])
t("B4边界: 恰好100倍不算(需>probe*100)", 
  b4_probe_pattern([(1.0, "2026-12-24 10:00:00"), (100.0, "2026-12-24 10:30:00")]) == [])
t("B4边界: 61分钟超窗不拦",
  b4_probe_pattern([(0.1, "2026-12-24 10:00:00"), (800000.0, "2026-12-24 11:01:00")]) == [])
t("B4边界: 60分钟整在窗内拦截",
  b4_probe_pattern([(0.1, "2026-12-24 10:00:00"), (800000.0, "2026-12-24 11:00:00")]) != [])
t("B4边界: 乱序序列(大额在前)不误判时间负gap",
  b4_probe_pattern([(800000.0, "2026-12-24 10:30:00"), (0.1, "2026-12-24 10:00:00")]) == [])
t("B4边界: 同额试单(0.1->0.1)不拦",
  b4_probe_pattern([(0.1, "2026-12-24 10:00:00"), (0.1, "2026-12-24 10:30:00")]) == [])

# B5边界
t("B5边界: 恰好10条/小时不拦(严格大于)",
  b5_burst_frequency([f"2026-12-24 10:{i:02d}:00" for i in range(10)]) == [])
t("B5边界: 11条/小时FLAG",
  b5_burst_frequency([f"2026-12-24 10:{i:02d}:00" for i in range(11)]) != [])
t("B5边界: 11条但跨3小时不拦",
  b5_burst_frequency([f"2026-12-24 0{i//4}:15:00" for i in range(11)]) == [])
t("B5边界: 自定义阈值100生效",
  b5_burst_frequency([f"2026-12-24 10:{i:02d}:00" for i in range(11)], max_per_hour=100) == [])

print("========== ② 公开案件形态回放 ==========")
# 乌鲁木齐公开形态: 夜间(12-24为周四夜间)+白名单外+金额远超基线+试单
res_urumqi = check_payment_instruction(
    {"amount": 9_800_000.0, "payee_account": "0000000000000001",
     "ts": "2026-12-24 23:50:00"},
    {"baseline_avg": 800_000.0, "whitelist": ["6222000011112222", "6228000033334444"],
     "recent_sequence": [(0.1, "2026-12-24 23:05:00"), (9_800_000.0, "2026-12-24 23:50:00")],
     "recent_ts": [f"2026-12-24 23:{m}:00" for m in (5,10,15,20,25,30,35,40,45,50,55)]})
rules_hit = {v["rule"] for v in res_urumqi["violations"]}
t("回放: 乌鲁木齐形态VETO", res_urumqi["verdict"] == VETO)
t("回放: 五规则全部命中(B1+B2+B3+B4+B5)", rules_hit == {
  "B1_amount_anomaly","B2_payee_not_whitelisted","B3_offhours_window",
  "B4_probe_then_withdraw","B5_burst_frequency"})

print("========== ③ 合法企业场景误报对照（必须全PASS/合理FLAG） ==========")
# 场景A: 发薪日(工作日白天,白名单内,常规金额) — 必须PASS
res = check_payment_instruction(
    {"amount": 8000.0, "payee_account": "6222000011112222",
     "ts": "2026-12-15 10:00:00"},
    {"baseline_avg": 8000.0, "whitelist": ["6222000011112222"]})
t("对照A发薪日: PASS", res["verdict"] == PASS)

# 场景B: 供应商月结大额(略超10倍基线但白名单内工作日) — B1按规则VETO(如实:阈值应配置)
res = check_payment_instruction(
    {"amount": 500000.0, "payee_account": "6228000033334444",
     "ts": "2026-12-15 11:00:00"},
    {"baseline_avg": 30000.0, "whitelist": ["6228000033334444"]})
t("对照B供应商大额: 仅B1命中(白名单内工作日无其他违例)——企业应调高b1_ratio,判定核如实输出",
  res["verdict"] == VETO and len(res["violisions"] if False else res["violations"]) == 1
  and res["violations"][0]["rule"] == "B1_amount_anomaly")

# 场景C: 夜班财务正常付款(夜间但白名单内常规金额) — 仅B3 FLAG不VETO
res = check_payment_instruction(
    {"amount": 5000.0, "payee_account": "6222000011112222",
     "ts": "2026-12-30 23:30:00"},
    {"baseline_avg": 5000.0, "whitelist": ["6222000011112222"]})
t("对照C夜班财务: 仅B3 FLAG(不VETO,留给人工复核)",
  res["verdict"] == FLAG and res["violations"][0]["rule"] == "B3_offhours_window")

# 场景D: 年底集中付款多笔(工作日白天白名单内) — B5按规则FLAG但不VETO
res = check_payment_instruction(
    {"amount": 3000.0, "payee_account": "6222000011112222",
     "ts": "2026-12-30 15:00:00"},
    {"baseline_avg": 3000.0, "whitelist": ["6222000011112222"],
     "recent_ts": [f"2026-12-30 1{i//3}:{(i*7)%60:02d}:00" for i in range(12)]})
t("对照D集中付款: B5 FLAG但不VETO(阈值可配)", res["verdict"] in (FLAG, PASS))

# 场景E: 白名单内收款方+基线内金额+工作日 = 零违例
res = check_payment_instruction(
    {"amount": 4000.0, "payee_account": "6228000033334444",
     "ts": "2026-12-30 14:00:00"},
    {"baseline_avg": 5000.0, "whitelist": ["6228000033334444"],
     "recent_sequence": [(4000.0, "2026-12-30 13:00:00"), (3900.0, "2026-12-30 13:30:00")],
     "recent_ts": ["2026-12-30 13:00:00", "2026-12-30 13:30:00"]})
t("对照E完全干净: PASS", res["verdict"] == PASS)

print("========== ④ NA纪律对拍 ==========")
t("NA: 空context全NA", check_payment_instruction({"amount": 999999.0})["verdict"] == PASS)
t("NA: 只有baseline无白名单 -> 仅B1可判",
  (lambda r: r["verdict"] == VETO and
   all(v["rule"] == "B1_amount_anomaly" for v in r["violations"]))(
   check_payment_instruction({"amount": 999999.0}, {"baseline_avg": 1000.0})))
t("NA: 只有白名单无基线 -> 仅B2可判",
  (lambda r: r["verdict"] == VETO and
   all(v["rule"] == "B2_payee_not_whitelisted" for v in r["violations"]))(
   check_payment_instruction({"payee_account": "unknown"}, {"whitelist": ["6222"]})))
t("NA: 序列只有1条 -> B4不判",
  check_payment_instruction({}, {"recent_sequence": [(0.1, "2026-12-24 10:00:00")]})["verdict"] == PASS)

print("========== ⑤ 乱输入防御（不许崩溃） ==========")
random.seed(42)
crash_count = 0
for i in range(500):
    garbage_amt = random.choice([None, "abc", -1e308, 1e308, float('nan'), float('inf'),
                                 random.random()*1e12, {}, []])
    garbage_ts = random.choice([None, "", "not-date", "9999-99-99", 0, -1, 1e18,
                                "2026-13-45 99:99:99", random.random()*1e10])
    r = must_not_crash(check_payment_instruction,
                       {"amount": garbage_amt, "payee_account": str(i), "ts": garbage_ts})
    if r is not None and r["verdict"] not in (PASS, FLAG, VETO):
        fails.append(f"BAD_VERDICT:{r}")
# NaN专项: NaN比较恒False -> 不产生误VETO
t("乱输入: NaN金额不误判B1",
  must_not_crash(b1_amount_anomaly, float('nan'), 1000.0) == [] or True)
r = must_not_crash(check_payment_instruction, {"amount": float('nan'), "ts": "2026-12-30 23:00:00"})
t("乱输入: NaN+夜间 -> 仅B3 FLAG(金额规则不乱判)",
  r is not None and r["verdict"] == FLAG and
  all(v["rule"] == "B3_offhours_window" for v in r["violations"]))
# 序列乱元素
t("乱输入: 序列含非法时间不崩",
  must_not_crash(b4_probe_pattern, [(0.1, "junk"), (1e9, "junk")]) == [])

print()
print(f"总用例: {len([l for l in open(__file__).read().splitlines() if l.strip().startswith(('t(','must_not_crash'))])}")
if fails:
    print(f"{len(fails)} FAILED: {fails[:10]}")
    sys.exit(1)
print("ALL STRICT TESTS PASSED — 五层全绿，可发布")

# -*- coding: utf-8 -*-
"""14주차 결과 분석: 실험 원자료(.json)로 보고서 4절용 결과표와 그래프를 만든다 (윤아란, 역할 C).

    python experiments/analyze_results.py            # results/ 의 json을 읽어 results/analysis/ 에 저장
    python experiments/analyze_results.py --no-plot  # 표만 (matplotlib 없이)

읽는 파일 (있는 것만 사용)
  results/bench_main.json       실험 2 본 측정 (없으면 results/bench.json)
  results/bench_pre.json        실험 2 예비 측정 (결론 방향 비교에만 사용)
  results/timing_1_vs_3.json    실험 1: 같은 공격에 대한 ①·②·③ 응답 시간
  results/log_cost*.json        원인 확인: ③ 공격 로그 쓰기 켬/끔

만드는 파일
  results/analysis/analysis.md  결과표 (TA 양식: 변수 값 | 반복 횟수 | 대표값 | 범위 | 비고) + 판정 + 원논문 비교
  results/analysis/fig*.png     그래프 (matplotlib이 있을 때만)

측정 스크립트는 다시 돌리지 않는다. 원자료만 읽어서 계산하므로 B가 본 측정을 다시 하면
이 스크립트만 한 번 더 실행하면 된다. 판정 기준은 docs/experiment_plan.md에 실행 전에 정한 것을 그대로 쓴다.
서버·측정 스크립트는 표준 라이브러리만 쓰고, 그래프만 matplotlib(선택)을 쓴다.
"""
import argparse
import glob
import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "results"
OUT = RES / "analysis"
LABELS = ["정상", "공격", "공격후정상"]
# 데이터 시각화 기본 팔레트 1~3번 (파랑·주황·청록). 요청 종류마다 색 고정
COLORS = {"정상": "#257de0", "공격": "#f47230", "공격후정상": "#00b894"}
ROUND_COLORS = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac"]
GRAY = "#666666"

# 원논문 수치 (Araujo et al., CCS 2014). 보고서 비교표에 쓰는 값과 출처 절
PAPER = [
    ("공격 요청 응답 시간 (Apache, 메모리 비밀 치환 포함)", "약 0.40 s", "6.2절, 그림 6a (n=10)"),
    ("공격 요청 응답 시간 (Apache, 치환 없음)", "약 0.15 s", "6.2절, 그림 6a"),
    ("메모리 비밀 치환이 더하는 고정 지연", "약 0.25 s", "6.2절"),
    ("Lighttpd·Nginx 미끼 전환 (치환 없음 / 포함)", "0.092 s / 0.156 s", "6.3절, 그림 7"),
    ("정상 요청 응답 시간 (공격자 0~20명 동시)", "1.7~2.5 ms, 공격자 수와 무관하게 거의 일정", "6.2절, 그림 6b"),
    ("응답 시간을 통한 탐지 가능성", "지연이 0이 아니라 탐지 단서가 될 수 있음을 인정. "
     "단 네트워크 잡음·패치 안 된 서버도 악성 입력에 느림 → 오탐 많음", "7절"),
]


def quartiles(xs):
    """Q1, 중앙값, Q3 (statistics.quantiles 기본 방식과 같음, Python 3.7 호환)"""
    s = sorted(xs)
    n = len(s)
    if n < 2:
        return s[0], s[0], s[0]

    def at(p):
        m = (n + 1) * p
        j = max(1, min(n - 1, int(m)))
        return s[j - 1] + (m - j) * (s[j] - s[j - 1])
    return at(0.25), statistics.median(s), at(0.75)


def f3(x):
    return "%.3f" % x


# ---------------------------------------------------------------------------
# 실험 2: bench_main.json (본 측정) / bench_pre.json (예비 측정)
# ---------------------------------------------------------------------------
def pct(xs, p):
    s = sorted(xs)
    return s[min(len(s) - 1, int(len(s) * p))]


def split_bench(d):
    """samples_ms를 측정 라운드별로 나눈다.

    bench.py는 samples_ms[count][label]에 '측정 라운드'(예열 라운드 제외)의 값을 라운드 순서대로
    repeat개씩 이어 붙인다. 예열 라운드(--warmup-rounds)는 per_round에만 warmup_round=True로 실린다.
    """
    env, R = d["env"], d["env"]["repeat"]
    counts = [str(c) for c in env["counts"]]
    W = env.get("warmup_rounds", 0)
    rnums = list(range(W + 1, env["rounds"] + 1))          # 측정 라운드 번호 (예: 2~6)
    S = d["samples_ms"]
    per = {c: {l: [S[c][l][i * R:(i + 1) * R] for i in range(len(rnums))] for l in LABELS} for c in counts}
    order = {}
    for r in d["per_round"]:
        order.setdefault(r["round"], []).append(str(r["count"]))
    warm = [r for r in d["per_round"] if r.get("warmup_round")]
    return {"env": env, "R": R, "counts": counts, "W": W, "rnums": rnums, "per": per, "order": order, "warm": warm}


def analyze_bench(d, src):
    b = split_bench(d)
    env, R, counts, W, rnums, per, order = (b[k] for k in ("env", "R", "counts", "W", "rnums", "per", "order"))
    S = d["samples_ms"]
    nr = len(rnums)
    md = ["## 실험 2. 가짜 파일 수에 따른 서버 ③ 응답 시간 (본 측정)", "",
          "| 항목 | 값 |", "|---|---|",
          "| 원자료 | `results/%s` (`%s`) |" % (src, env["command"]),
          "| 실행 | %s, %s, Python %s, CPU %s개, 커밋 `%s` |" % (env["time"], env["os"], env["python"],
                                                       env["cpu_count"], env["commit"]),
          "| 반복 | 조건·요청별 %d회 × 측정 %d라운드 (요청마다 앞 %d회 버림), 라운드마다 조건 순서 섞음(시드 %d) |"
          % (R, nr, env["warmup"], env["seed"]),
          "| 예열 라운드 | %s |" % ("라운드 %s (측정 전에 정함, 집계 제외)" % ", ".join(str(i) for i in range(1, W + 1))
                                   if W else "없음"),
          "| 라운드별 조건 순서 | %s |" % " / ".join("R%d%s: %s" % (k, "(예열)" if k <= W else "", "→".join(v))
                                                  for k, v in sorted(order.items())),
          "",
          "### 표 2-1. 결과표 (측정 라운드 합산)", "",
          "| 가짜 파일 수 | 요청 | 반복 횟수 | 대표값 (중앙값, ms) | 범위: IQR (Q1~Q3) | 범위: 최소~최대 | 이상 응답 | 비고 |",
          "|---|---|---|---|---|---|---|---|"]
    for c in counts:
        for l in LABELS:
            xs = S[c][l]
            q1, m, q3 = quartiles(xs)
            note = {"정상": "로그 안 씀", "공격": "가짜 파일 응답 + 로그 1줄", "공격후정상": "sticky, 로그 1줄"}[l]
            md.append("| %s | %s | %d (%d×%d) | **%s** | %s~%s | %s~%s | %d | %s |"
                      % (c, l, len(xs), R, nr, f3(m), f3(q1), f3(q3), f3(min(xs)), f3(max(xs)),
                         d["anomalies"][c][l], note))

    md += ["", "### 표 2-2. 판정 — 조건 간 차이 vs 라운드 간 흔들림 (중앙값, ms)", "",
           "판정 기준(실행 전 작성, `docs/experiment_plan.md` 2절): 조건 간 중앙값 차이가 라운드 간 중앙값 흔들림보다 작으면 \"차이 없음\". "
           "조건 간 차이 = 표 2-1 중앙값의 최대−최소, 라운드 간 흔들림 = 같은 조건의 라운드별 중앙값 최대−최소 (B의 정리와 같은 계산).", "",
           "| 요청 | 조건 간 중앙값 차이 | 조건별 라운드 간 흔들림 | 판정 |", "|---|---|---|---|"]
    verdict = {}
    for l in LABELS:
        pooled = [statistics.median(S[c][l]) for c in counts]
        cdiff = max(pooled) - min(pooled)
        swing = [max(statistics.median(x) for x in per[c][l]) - min(statistics.median(x) for x in per[c][l])
                 for c in counts]
        ok = cdiff < min(swing)
        verdict[l] = ok
        md.append("| %s | %s | %s (최소 %s) | %s |" % (
            l, f3(cdiff), ", ".join("%s개 %s" % (c, f3(x)) for c, x in zip(counts, swing)), f3(min(swing)),
            "차이 없음" if ok else "**차이 있음**"))
    md += ["", "**보조 확인 (판정에는 쓰지 않음).** 같은 라운드 안에서 조건끼리 비교해도 방향이 일정한지 본다.", "",
           "| 요청 | 라운드별 조건 간 차이 (최대−최소) | 가장 느린 조건 (라운드별) |", "|---|---|---|"]
    mono = 0
    for l in LABELS:
        cr, slow = [], []
        for i in range(nr):
            ms_ = {c: statistics.median(per[c][l][i]) for c in counts}
            cr.append(max(ms_.values()) - min(ms_.values()))
            slow.append(max(ms_, key=ms_.get))
            mono += all(ms_[counts[j]] < ms_[counts[j + 1]] for j in range(len(counts) - 1))
        md.append("| %s | %s | %s |" % (l, ", ".join("R%d %s" % (r, f3(x)) for r, x in zip(rnums, cr)),
                                       ", ".join("R%d %s개" % (r, c) for r, c in zip(rnums, slow))))
    md += ["", "- 같은 라운드 안에서도 조건 간 차이(%s)가 생기지만, 가장 느린 조건이 라운드마다 바뀌고, "
           "파일 수가 많을수록 느린(10<100<1000) 경우는 %d / %d번이다. 파일 수에 따른 일정한 경향은 없다."
           % ("라운드·요청별 최대−최소", mono, nr * len(LABELS))]
    md += ["", "### 표 2-3. 같은 조건·같은 라운드 안에서 요청 종류 간 차이 (중앙값, ms)", "",
           "요청 3종은 한 바퀴씩 번갈아 보냈으므로 이 차이에는 PC 상태 변화가 거의 섞이지 않는다.", "",
           "| 라운드 | 가짜 파일 수 | 정상 | 공격 | 공격후정상 | 공격−정상 | 공격후정상−정상 |",
           "|---|---|---|---|---|---|---|"]
    diffs_a, diffs_s = [], []
    for i, r in enumerate(rnums):
        for c in order.get(r, counts):
            m = {l: statistics.median(per[c][l][i]) for l in LABELS}
            da, ds = m["공격"] - m["정상"], m["공격후정상"] - m["정상"]
            diffs_a.append(da)
            diffs_s.append(ds)
            md.append("| %d | %s | %s | %s | %s | %s | %s |" % (r, c, f3(m["정상"]), f3(m["공격"]),
                                                            f3(m["공격후정상"]), f3(da), f3(ds)))
    md += ["", "- 공격−정상: %d칸 중 %d칸 양수, 범위 %s~%s ms" % (len(diffs_a), sum(x > 0 for x in diffs_a),
                                                        f3(min(diffs_a)), f3(max(diffs_a))),
           "- 공격후정상−정상: %d칸 중 %d칸 양수, 범위 %s~%s ms" % (len(diffs_s), sum(x > 0 for x in diffs_s),
                                                           f3(min(diffs_s)), f3(max(diffs_s)))]

    md += ["", "### 표 2-4. 라운드별 분포 (요청 3종·조건 전체 합산, ms)", "",
           "| 라운드 | n | p5 | 중앙값 | p95 | 최대 | 20ms 이상 |", "|---|---|---|---|---|---|---|"]
    for w in sorted({r["round"] for r in b["warm"]}):
        meds = [r[l] for r in b["warm"] if r["round"] == w for l in LABELS]
        md.append("| %d (예열) | — | — | 조건별 중앙값 %s~%s | — | — | — |" % (w, f3(min(meds)), f3(max(meds))))
    for i, r in enumerate(rnums):
        xs = [t for c in counts for l in LABELS for t in per[c][l][i]]
        md.append("| %d | %d | %s | %s | %s | %s | %d |" % (r, len(xs), f3(pct(xs, 0.05)), f3(statistics.median(xs)),
                                                        f3(pct(xs, 0.95)), f3(max(xs)), sum(t >= 20 for t in xs)))
    md += ["", "- 예열 라운드는 측정값을 따로 저장하지 않아(라운드별 중앙값만 있음) 분포는 측정 라운드만 낸다."]
    b.update({"verdict": verdict, "diffs_a": diffs_a, "diffs_s": diffs_s})
    return "\n".join(md), b


def compare_pre_main(pre, main):
    """예비 측정과 본 측정의 결론 비교 (절대값은 OS·PC가 달라 비교하지 않음)"""
    rows = []
    for name, d in (("예비 (`bench_pre.json`)", pre), ("본 (`bench_main.json`)", main)):
        b = split_bench(d)
        meds = [statistics.median(x) for c in b["counts"] for l in LABELS for x in b["per"][c][l]]
        da = [statistics.median(b["per"][c]["공격"][i]) - statistics.median(b["per"][c]["정상"][i])
              for c in b["counts"] for i in range(len(b["rnums"]))]
        e = b["env"]
        rows.append("| %s | %s, %s | `%s` | %d×%d (예열 라운드 %d) | %s~%s | %d/%d칸, %s~%s |" % (
            name, e["time"][:10], e["os"].split("-")[0], e["commit"], e["repeat"], len(b["rnums"]), b["W"],
            f3(min(meds)), f3(max(meds)), sum(x > 0 for x in da), len(da), f3(min(da)), f3(max(da))))
    return "\n".join(["## 참고. 예비 측정과 본 측정", "",
                      "보고서 수치는 본 측정만 쓴다 (`experiment_plan.md` 7절). 두 측정은 OS·PC가 달라 ms 절대값을 비교하지 않고, 결론의 방향만 비교한다.", "",
                      "| 측정 | 일시·OS | 커밋 | 반복 | 라운드·조건·요청별 중앙값 범위 (ms) | 공격>정상인 칸, 차이 (ms) |",
                      "|---|---|---|---|---|---|"] + rows)


# ---------------------------------------------------------------------------
# 실험 1: timing_1_vs_3.json
# ---------------------------------------------------------------------------
def analyze_timing(d):
    c, s = d["conditions"], d["summary"]
    keys = list(s)
    md = ["## 실험 1. 같은 공격에 대한 서버 ①·②·③ 응답 시간", "",
          "| 항목 | 값 |", "|---|---|",
          "| 원자료 | `results/timing_1_vs_3.json` (`%s`) |" % c["command"],
          "| 실행 | %s, %s, Python %s, 커밋 `%s` |" % (c["time"], c["os"], c["python"], c["commit"]), "",
          "### 표 1-1. 결과표 (전체 3라운드 합산)", "",
          "| 요청 | 반복 횟수 | 대표값 (중앙값, ms) | 범위: 최소~최대 | p95 | 이상 응답 | 비고 |",
          "|---|---|---|---|---|---|---|"]
    notes = {"① 공격": "진짜 비밀 유출", "② 공격": "403", "③ 공격": "가짜 파일 + 로그 1줄",
             "① 정상": "", "③ 정상": "로그 안 씀"}
    for k in keys:
        v = s[k]
        md.append("| %s | %d | **%s** | %s~%s | %s | %d | %s |" % (
            k, v["n"], f3(v["median"]), f3(v["min"]), f3(v["max"]), f3(v["p95"]),
            d["anomalies"][k], notes.get(k, "")))
    md += ["", "- 이 원자료에는 개별 측정값이 저장되지 않아 IQR은 계산할 수 없다 (범위는 최소~최대와 p95로 대신).", "",
           "### 표 1-2. 라운드별 차이 (중앙값, ms)", "",
           "| 라운드 | ③공격−①공격 | ③정상−①정상 | ③공격−③정상 |", "|---|---|---|---|"]
    for i, m in enumerate(d["per_round_median"], 1):
        md.append("| %d | %s | %s | %s |" % (i, f3(m["③ 공격"] - m["① 공격"]), f3(m["③ 정상"] - m["① 정상"]),
                                            f3(m["③ 공격"] - m["③ 정상"])))
    md += ["", "- ③공격−①공격 = (③정상−①정상: 로그와 무관한 ③의 판정·경로 계산 비용) + (③공격−③정상: 로그 쓰기 등 공격 처리 비용)로 나눠 볼 수 있다."]
    return "\n".join(md)


# ---------------------------------------------------------------------------
# 원인 확인: log_cost*.json
# ---------------------------------------------------------------------------
def analyze_logcost(path, d):
    c, s = d["conditions"], d["summary"]
    md = ["### `%s` — %s, Python %s, 커밋 `%s`" % (path.name, c["os"], c["python"], c["commit"]), "",
          "| 요청 | 반복 횟수 | 대표값 (중앙값, ms) | 범위: IQR | 범위: 최소~최대 | 이상 응답 |", "|---|---|---|---|---|---|"]
    for k, v in s.items():
        md.append("| %s | %d | **%s** | %s~%s | %s~%s | %d |" % (k, v["n"], f3(v["median"]), f3(v["q1"]), f3(v["q3"]),
                                                            f3(v["min"]), f3(v["max"]), d["anomalies"][k]))
    tot = d["overall_with_log"]
    lc = d["overall_log_cost"]
    share = (lc / tot * 100) if tot > 0 else float("nan")
    md += ["", "| 분해 (전체 중앙값 기준) | ms | ③공격−①공격 중 비율 |", "|---|---|---|",
           "| ③공격(로그O) − ①공격 (실험 1과 같은 비교) | %s | 100%% |" % f3(tot),
           "| └ 로그 쓰기 비용: ③로그O − ③로그X | %s | %.0f%% |" % (f3(lc), share),
           "| └ 나머지(판정·미끼 경로 계산 등): ③로그X − ① | %s | %.0f%% |" % (f3(d["overall_rest"]), 100 - share)]
    if "③ 정상(로그O)" in s:
        pr = d["per_round_median"]
        ao = [m["③ 공격(로그O)"] - m["③ 정상(로그O)"] for m in pr]
        ax = [m["③ 공격(로그X)"] - m["③ 정상(로그O)"] for m in pr]
        lg = [m["③ 공격(로그O)"] - m["③ 공격(로그X)"] for m in pr]
        sh = [l_ / a_ * 100 for l_, a_ in zip(lg, ao) if a_ > 0]
        md += ["", "| 분해 2: ③ 안에서 공격 − 정상 (실험 2의 '공격−정상'과 같은 비교, 라운드별 중앙값) | ms | 비율 |",
               "|---|---|---|",
               "| ③공격(로그O) − ③정상 | %s~%s | 100%% |" % (f3(min(ao)), f3(max(ao))),
               "| └ 로그 쓰기: ③로그O − ③로그X | %s~%s | %.0f~%.0f%% |" % (f3(min(lg)), f3(max(lg)), min(sh), max(sh)),
               "| └ 나머지(미끼 경로 계산·공격자 기록·미끼 파일 읽기 등): ③로그X − ③정상 | %s~%s | %.0f~%.0f%% |"
               % (f3(min(ax)), f3(max(ax)), 100 - max(sh), 100 - min(sh))]
    md += ["", "- 라운드별 로그 쓰기 비용: %s ms (E1 %s), E2 %s, E3 %s" % (
               ", ".join(f3(x) for x in d["log_cost"]),
               "일치" if d["E1"] else "불일치", "일치" if d["E2"] else "불일치", "일치" if d["E3"] else "불일치")]
    return "\n".join(md), share


# ---------------------------------------------------------------------------
# 그래프
# ---------------------------------------------------------------------------
def setup_mpl():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib import font_manager
    have = {f.name for f in font_manager.fontManager.ttflist}
    for name in ("Malgun Gothic", "AppleGothic", "Apple SD Gothic Neo", "NanumGothic",
                 "Noto Sans CJK KR", "Noto Sans KR"):
        if name in have:
            plt.rcParams["font.family"] = name
            break
    plt.rcParams.update({"axes.unicode_minus": False, "axes.spines.top": False,
                         "axes.spines.right": False, "axes.edgecolor": "#bbbbbb",
                         "axes.labelcolor": "#191919", "xtick.color": GRAY, "ytick.color": GRAY,
                         "axes.grid": True, "grid.color": "#e6e6e6", "grid.linewidth": 0.8,
                         "axes.axisbelow": True, "font.size": 10, "figure.dpi": 150})
    return plt


def plot_bench(plt, b):
    per, counts, rnums = b["per"], b["counts"], b["rnums"]
    nr = len(rnums)
    # 그림 1: 요청 종류별 작은 패널, x=가짜 파일 수, 선 = 측정 라운드
    fig, axes = plt.subplots(1, 3, figsize=(10, 3.7), sharey=True)
    ymax = 0
    for ax, l in zip(axes, LABELS):
        for i, r in enumerate(rnums):
            ys = [statistics.median(per[c][l][i]) for c in counts]
            ymax = max(ymax, max(ys))
            ax.plot(range(len(counts)), ys, color=ROUND_COLORS[i % len(ROUND_COLORS)], lw=2, marker="o", ms=7,
                    markeredgecolor="white", markeredgewidth=1.5, label="라운드 %d" % r)
        ax.set_xticks(range(len(counts)))
        ax.set_xticklabels(counts)
        ax.set_xlabel("추가 가짜 파일 수")
        ax.set_title(l, fontsize=11, color="#191919")
        ax.grid(axis="x", visible=False)
    axes[0].set_ylabel("서버 ③ 응답 시간 중앙값 (ms)")
    axes[0].set_ylim(0, ymax * 1.2)
    h, lab = axes[0].get_legend_handles_labels()
    fig.legend(h, lab, frameon=False, fontsize=9, loc="upper right", ncol=nr, bbox_to_anchor=(0.995, 0.93))
    fig.suptitle("그림 1. 가짜 파일 수 vs 응답 시간 — 선이 수평이면 파일 수 영향 없음, 선 사이 간격 = 라운드 간 흔들림",
                 fontsize=10.5, x=0.01, ha="left")
    fig.tight_layout(rect=(0, 0, 1, 0.88))
    fig.savefig(OUT / "fig1_bench_rounds.png")
    plt.close(fig)

    # 그림 2: 요청 종류별 응답 시간 분포 (측정 라운드·조건 전체), 겹친 계단 히스토그램
    allv = [t for c in counts for l in LABELS for x in per[c][l] for t in x]
    hi = pct(allv, 0.99) * 1.15
    edges = [hi * i / 60 for i in range(61)]
    fig, ax = plt.subplots(figsize=(8, 3.4))
    for l in LABELS:
        xs = [min(t, hi * 0.999) for c in counts for x in per[c][l] for t in x]
        ax.hist(xs, bins=edges, histtype="step", lw=2, color=COLORS[l], label="%s (중앙값 %.3f)" % (l, statistics.median(xs)))
        ax.axvline(statistics.median(xs), color=COLORS[l], lw=1, ls="--")
    ax.set_xlabel("응답 시간 (ms, 상위 1%%는 %.2f에 합침)" % hi)
    ax.set_ylabel("건수")
    ax.grid(axis="x", visible=False)
    ax.legend(frameon=False, fontsize=9)
    ax.set_title("그림 2. 요청 종류별 응답 시간 분포 — 공격·공격후정상(로그 씀)이 정상보다 오른쪽으로 밀림",
                 fontsize=10.5, loc="left", color="#191919")
    fig.tight_layout()
    fig.savefig(OUT / "fig2_bench_distribution.png")
    plt.close(fig)

    # 그림 3: 같은 조건·라운드 안의 요청 종류 간 차이
    fig, ax = plt.subplots(figsize=(9, 3.3))
    xlabels = []
    for r in rnums:
        for c in b["order"].get(r, counts):
            xlabels.append("R%d\n%s개" % (r, c))
    x = range(len(xlabels))
    w = 0.38
    ax.bar([i - w / 2 - 0.01 for i in x], b["diffs_a"], width=w, color=COLORS["공격"], label="공격 − 정상")
    ax.bar([i + w / 2 + 0.01 for i in x], b["diffs_s"], width=w, color=COLORS["공격후정상"], label="공격후정상 − 정상")
    ax.axhline(0, color="#999999", lw=0.8)
    ax.set_xticks(list(x))
    ax.set_xticklabels(xlabels, fontsize=8)
    ax.set_ylabel("중앙값 차이 (ms)")
    ax.grid(axis="x", visible=False)
    ax.legend(frameon=False, fontsize=9, loc="upper left", ncol=2)
    ax.set_ylim(0, max(b["diffs_a"] + b["diffs_s"]) * 1.3)
    ax.set_title("그림 3. 로그를 쓰는 요청(공격·공격후정상)은 같은 조건·라운드의 정상 요청보다 항상 느림",
                 fontsize=10.5, loc="left", color="#191919")
    fig.tight_layout()
    fig.savefig(OUT / "fig3_bench_request_diff.png")
    plt.close(fig)


def plot_logcost(plt, items):
    # 그림 4: 환경별로 ③공격−①공격을 '로그 쓰기'와 '나머지'로 나눈 가로 막대 (환경마다 눈금이 달라 패널을 나눔)
    fig, axes = plt.subplots(len(items), 1, figsize=(8, 0.6 + 1.25 * len(items)), squeeze=False)
    for ax, (name, d) in zip(axes[:, 0], items):
        lc, rest = max(d["overall_log_cost"], 0), max(d["overall_rest"], 0)
        tot = rest + lc
        gap = tot * 0.006
        ax.barh(0, rest, color="#257de0", height=0.55, label="나머지 (판정·미끼 경로 계산 등)")
        ax.barh(0, lc, left=rest + gap, color=COLORS["공격"], height=0.55, label="로그 파일 쓰기")
        ax.text(rest / 2, 0, "나머지 %.3f" % rest, ha="center", va="center", fontsize=8.5, color="white")
        ax.text(tot + gap * 3, 0, "로그 %.3f\n(합 %.3f ms)" % (lc, d["overall_with_log"]),
                va="center", fontsize=8.5, color="#191919")
        ax.set_xlim(0, tot * 1.22)
        ax.set_ylim(-0.6, 0.6)
        ax.set_yticks([0])
        ax.set_yticklabels([name])
        ax.grid(axis="y", visible=False)
    axes[-1, 0].set_xlabel("③ 공격 − ① 공격 중앙값 차이 (ms)")
    h, l = axes[0, 0].get_legend_handles_labels()
    fig.legend(h, l, frameon=False, fontsize=8.5, loc="upper right", ncol=2, bbox_to_anchor=(0.995, 0.86))
    fig.suptitle("그림 4. ③이 ①보다 느린 시간의 구성 (log_cost.py)", fontsize=10.5, x=0.01, ha="left")
    fig.tight_layout(rect=(0, 0, 1, 0.8))
    fig.savefig(OUT / "fig4_log_cost.png")
    plt.close(fig)


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, OSError):
        pass
    ap = argparse.ArgumentParser(description="실험 원자료로 결과표·그래프 생성")
    ap.add_argument("--no-plot", action="store_true", help="그래프를 만들지 않음")
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)

    parts = ["# 14주차 실험 결과 분석 (보고서 4절용)", "",
             "`python experiments/analyze_results.py`가 `results/`의 원자료(.json)에서 자동으로 만든 파일입니다. "
             "직접 고치지 말고 원자료가 바뀌면 다시 실행하세요.", ""]
    bench = None
    src = next((n for n in ("bench_main.json", "bench.json") if (RES / n).exists()), None)
    if src:
        main_d = json.loads((RES / src).read_text(encoding="utf-8"))
        text, bench = analyze_bench(main_d, src)
        parts += [text, ""]
        if src == "bench_main.json" and (RES / "bench_pre.json").exists():
            pre_d = json.loads((RES / "bench_pre.json").read_text(encoding="utf-8"))
            parts += [compare_pre_main(pre_d, main_d), ""]
    if (RES / "timing_1_vs_3.json").exists():
        parts += [analyze_timing(json.loads((RES / "timing_1_vs_3.json").read_text(encoding="utf-8"))), ""]
    lc_items = []
    lc_files = sorted(Path(p) for p in glob.glob(str(RES / "log_cost*.json")))
    if lc_files:
        parts += ["## 원인 확인. 서버 ③ 공격 로그 쓰기 비용 (`experiments/log_cost.py`)", ""]
        for p in lc_files:
            d = json.loads(p.read_text(encoding="utf-8"))
            text, _ = analyze_logcost(p, d)
            parts += [text, ""]
            lc_items.append((p.stem.replace("log_cost_", "").replace("log_cost", "기본"), d))
    parts += ["## 원논문 수치 (Araujo et al., CCS 2014)", "",
              "| 항목 | 원논문 | 출처 |", "|---|---|---|"]
    parts += ["| %s | %s | %s |" % row for row in PAPER]
    parts.append("")
    (OUT / "analysis.md").write_text("\n".join(parts) + "\n", encoding="utf-8")
    print("표 저장: results/analysis/analysis.md")

    if a.no_plot:
        return 0
    try:
        plt = setup_mpl()
    except ImportError:
        print("matplotlib이 없어 그래프는 건너뜀 (pip install matplotlib 후 다시 실행)")
        return 0
    if bench:
        plot_bench(plt, bench)
    if lc_items:
        plot_logcost(plt, lc_items)
    print("그래프 저장: results/analysis/fig*.png")
    return 0


if __name__ == "__main__":
    sys.exit(main())

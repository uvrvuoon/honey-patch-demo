# -*- coding: utf-8 -*-
"""14주차 원인 확인 실험: 서버 ③이 ①보다 느린 이유가 '공격 로그 파일 쓰기'인가? (윤아란)

    python experiments/log_cost.py                        # 기본: 200회 × 3라운드, 워밍업 5회
    python experiments/log_cost.py --repeat 50 --rounds 1 # 빠른 시험 실행

배경
  - 실험 1(timing_1_vs_3.py)에서 ③ 공격이 ① 공격보다 중앙값 1.591ms 느렸다 (반례 C9).
  - 13주차 TA 공통 피드백: "원논문 한계로 분류한 응답 지연 중 일부는 원인이 구현(로그 쓰기 등)에 있음".
  - 지금까지는 '③ 안에서 공격(로그 씀)이 정상(로그 안 씀)보다 느리다'는 간접 근거만 있었다.
    이 실험은 다른 조건은 그대로 두고 로그 파일 쓰기만 끈 ③을 함께 재서 직접 비교한다.

설계 (변수 하나: 공격 로그 파일 쓰기 켬/끔)
  - 측정 대상 4종을 한 바퀴로 묶어, 바퀴마다 순서를 섞어(시드 15 고정) 번갈아 보낸다.
        ① 공격          서버 ①                              ../secret/passwords.txt (10.0.0.66)
        ③ 공격(로그O)   서버 ③ 원본                         ../secret/passwords.txt (10.0.0.66)
        ③ 공격(로그X)   서버 ③ + 로그 파일 쓰기만 끔         ../secret/passwords.txt (10.0.0.66)
        ③ 정상(로그O)   서버 ③ 원본                         report.txt (10.0.0.10) ← 로그를 안 쓰는 요청
    '로그X'는 experiments/_honeypatch_nolog.py가 서버 ③을 불러와 _event()의 파일 쓰기만 뺀 것이다.
    서버 코드(servers/)는 수정하지 않는다.
  - 라운드마다 서버를 새로 띄움. 앞의 W바퀴는 워밍업으로 버림 (측정 전에 정함, 결과를 보고 바꾸지 않음).
  - 대표값은 중앙값. 라운드별 중앙값도 따로 낸다.
  - 응답 내용도 매번 검사 (① 공격=진짜 유출, ③ 공격=가짜, 정상=공개 파일). 다르면 이상 응답.
  - 라운드마다 logs/honeypatch.log 새 줄 수가 '③ 공격(로그O) 요청 수'와 같은지 확인
    (로그X 서버가 실제로 로그를 쓰지 않았는지 확인).

기대 결과 (실행 전 작성, 결과에 맞춰 고치지 않음)
  E1. 모든 라운드에서 ③ 공격(로그O)이 ③ 공격(로그X)보다 느리다 (로그 쓰기 비용 > 0)
  E2. ③ 공격(로그X) − ① 공격 전체 중앙값 차이 < 1.0ms (13주차 실험 1의 E1과 같은 기준.
      로그 쓰기를 빼면 원래 예상대로 ①과 거의 같아야 한다)
  E3. 이상 응답 0, 로그 줄 수 = ③ 공격(로그O) 요청 수

끝나면 logs/honeypatch.log 를 실행 전 상태로 되돌린다.
결과: results/log_cost.md, results/log_cost.json
"""
import argparse
import json
import os
import platform
import random
import socket
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "cases" / "fixed"))  # test_cases 재사용
from test_cases import DECOY_LOG, RESULT_DIR, ROOT, classify, free_port, start_server  # noqa: E402

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
ATTACK = "../secret/passwords.txt"
NOLOG = Path(__file__).resolve().parent / "_honeypatch_nolog.py"
SERIES = [  # (이름, 서버 키, file, XFF, 기대 판정)
    ("① 공격", "s1", ATTACK, "10.0.0.66", "leak"),
    ("③ 공격(로그O)", "s3", ATTACK, "10.0.0.66", "fake"),
    ("③ 공격(로그X)", "s3n", ATTACK, "10.0.0.66", "fake"),
    ("③ 정상(로그O)", "s3", "report.txt", "10.0.0.10", "public"),
]
E2_LIMIT_MS = 1.0


def start_nolog(port):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.Popen([sys.executable, str(NOLOG), "--port", str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    for _ in range(50):
        if proc.poll() is not None:
            raise RuntimeError("로그X 서버가 바로 종료됨")
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return proc
        except OSError:
            time.sleep(0.1)
    proc.kill()
    raise RuntimeError("로그X 서버가 뜨지 않음")


def once(port, name, xff):
    url = "http://127.0.0.1:%d/download?file=%s" % (port, urllib.parse.quote(name, safe=""))
    req = urllib.request.Request(url, headers={"X-Forwarded-For": xff})
    t0 = time.perf_counter()
    try:
        with OPENER.open(req, timeout=10) as r:
            status, raw = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read()
    except (urllib.error.URLError, OSError):
        status, raw = None, b""
    ms = (time.perf_counter() - t0) * 1000
    return ms, classify(status, raw.decode("utf-8", "replace"))[0]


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


def summary(xs):
    xs = sorted(xs)
    q = quartiles(xs)
    return {"n": len(xs), "median": round(statistics.median(xs), 3),
            "q1": round(q[0], 3), "q3": round(q[2], 3),
            "mean": round(statistics.mean(xs), 3),
            "p95": round(xs[min(len(xs) - 1, int(len(xs) * 0.95))], 3),
            "min": round(xs[0], 3), "max": round(xs[-1], 3)}


def log_lines():
    if not DECOY_LOG.exists():
        return 0
    with open(DECOY_LOG, "rb") as f:
        return sum(1 for _ in f)


def commit():
    try:
        h = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True,
                           text=True, encoding="utf-8", errors="replace").stdout.strip()
        dirty = subprocess.run(["git", "status", "--porcelain", "servers"], cwd=ROOT, capture_output=True,
                               text=True, encoding="utf-8", errors="replace").stdout.strip()
        return (h or "?") + (" (servers 수정됨)" if dirty else "")
    except OSError:
        return "?"


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, OSError):
        pass
    p = argparse.ArgumentParser(description="서버 ③ 로그 쓰기 비용 확인")
    p.add_argument("--repeat", type=int, default=200, help="라운드당 측정 바퀴 수 (기본 200)")
    p.add_argument("--rounds", type=int, default=3, help="라운드 수 (기본 3)")
    p.add_argument("--warmup", type=int, default=5, help="버리는 바퀴 수 (기본 5)")
    p.add_argument("--label", default="", help="결과 파일 이름 뒤에 붙일 말 (예: linux)")
    p.add_argument("--no-save", action="store_true")
    a = p.parse_args()

    rng = random.Random(15)
    DECOY_LOG.parent.mkdir(parents=True, exist_ok=True)
    log_backup = DECOY_LOG.read_bytes() if DECOY_LOG.exists() else None
    t_start = time.time()
    names = [s[0] for s in SERIES]
    raw = {n: [] for n in names}
    per_round, log_check = [], []
    anomalies = {n: 0 for n in names}
    try:
        for rnd in range(1, a.rounds + 1):
            ports, procs = {}, []
            try:
                ports["s1"] = free_port()
                procs.append(start_server("vulnerable_server.py", ports["s1"]))
                ports["s3"] = free_port()
                procs.append(start_server("honeypatch_server.py", ports["s3"]))
                ports["s3n"] = free_port()
                procs.append(start_nolog(ports["s3n"]))
                before = log_lines()
                rtimes = {n: [] for n in names}
                for lap in range(a.warmup + a.repeat):
                    order = SERIES[:]
                    rng.shuffle(order)
                    for name, key, f, xff, want in order:
                        ms, verdict = once(ports[key], f, xff)
                        if lap < a.warmup:
                            continue
                        rtimes[name].append(ms)
                        if verdict != want:
                            anomalies[name] += 1
                added = log_lines() - before
                log_check.append({"round": rnd, "log_lines": added, "expected": a.warmup + a.repeat})
            finally:
                for pr in procs:
                    pr.terminate()
                    pr.wait()
            med = {k: round(statistics.median(v), 3) for k, v in rtimes.items()}
            med["round"] = rnd
            per_round.append(med)
            for k, v in rtimes.items():
                raw[k].extend(v)
            print("라운드 %d 중앙값(ms): %s | 로그 새 줄 %d (기대 %d)"
                  % (rnd, ", ".join("%s %.3f" % (k, med[k]) for k in names), added, a.warmup + a.repeat))
    finally:
        if log_backup is None:
            if DECOY_LOG.exists():
                DECOY_LOG.unlink()
        else:
            DECOY_LOG.write_bytes(log_backup)

    total = {k: summary(v) for k, v in raw.items()}
    log_cost = [round(m["③ 공격(로그O)"] - m["③ 공격(로그X)"], 3) for m in per_round]
    rest = [round(m["③ 공격(로그X)"] - m["① 공격"], 3) for m in per_round]
    with_log = [round(m["③ 공격(로그O)"] - m["① 공격"], 3) for m in per_round]
    swing = {k: round(max(m[k] for m in per_round) - min(m[k] for m in per_round), 3) for k in names}
    overall_rest = round(total["③ 공격(로그X)"]["median"] - total["① 공격"]["median"], 3)
    overall_with = round(total["③ 공격(로그O)"]["median"] - total["① 공격"]["median"], 3)
    overall_log = round(total["③ 공격(로그O)"]["median"] - total["③ 공격(로그X)"]["median"], 3)
    e1 = all(d > 0 for d in log_cost)
    e2 = abs(overall_rest) < E2_LIMIT_MS
    e3 = sum(anomalies.values()) == 0 and all(c["log_lines"] == c["expected"] for c in log_check)

    print()
    for k, s in total.items():
        print("  %-12s 중앙값 %.3f  IQR %.3f~%.3f  p95 %.3f  최소 %.3f  최대 %.3f  이상 응답 %d"
              % (k, s["median"], s["q1"], s["q3"], s["p95"], s["min"], s["max"], anomalies[k]))
    print()
    print("E1 라운드별 로그 쓰기 비용(③로그O−③로그X) %s ms → %s" % (log_cost, "기대대로" if e1 else "기대와 다름"))
    print("E2 ③로그X−① 전체 중앙값 차이 %.3f ms (기대 < %.1f) → %s"
          % (overall_rest, E2_LIMIT_MS, "기대대로" if e2 else "기대와 다름"))
    print("E3 이상 응답 %d, 로그 줄 수 %s → %s" % (sum(anomalies.values()), log_check,
                                              "기대대로" if e3 else "기대와 다름"))
    print("참고: ③로그O−① 전체 %.3f ms (실험 1의 C9와 같은 비교)" % overall_with)
    print("소요 %.1f초" % (time.time() - t_start))

    if not a.no_save:
        cond = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "os": platform.platform(),
                "python": sys.version.split()[0], "cpu_count": os.cpu_count(), "commit": commit(),
                "command": "python experiments/log_cost.py --repeat %d --rounds %d --warmup %d%s"
                           % (a.repeat, a.rounds, a.warmup, (" --label " + a.label) if a.label else "")}
        save(a.label, cond, names, total, per_round, anomalies, log_check, log_cost, rest, with_log,
             swing, overall_rest, overall_with, overall_log, e1, e2, e3,
             {k: [round(x, 3) for x in v] for k, v in raw.items()}, a.repeat)
    return 0 if (e1 and e2 and e3) else 1


def save(label, cond, names, total, per_round, anomalies, log_check, log_cost, rest, with_log,
         swing, overall_rest, overall_with, overall_log, e1, e2, e3, samples, repeat):
    RESULT_DIR.mkdir(parents=True, exist_ok=True)
    stem = "log_cost" + ("_" + label if label else "")
    ok = lambda b: "일치" if b else "**불일치**"  # noqa: E731
    md = ["# 원인 확인 실험: 서버 ③ 공격 로그 쓰기 비용 — 윤아란", "",
          "- 실행 시각: %s" % cond["time"], "- OS: %s (CPU %s개)" % (cond["os"], cond["cpu_count"]),
          "- Python: %s / 커밋: %s" % (cond["python"], cond["commit"]),
          "- 실행 명령: `%s`" % cond["command"],
          "- 방법: 4종 요청을 한 바퀴로 묶어 순서를 섞어 번갈아 전송(시드 15), 라운드마다 서버 새로 실행, "
          "대표값 중앙값. '로그X'는 서버 ③에서 logs/honeypatch.log 쓰기만 끈 것(`experiments/_honeypatch_nolog.py`)", "",
          "## 전체 (ms)", "",
          "| 요청 | 횟수 | 중앙값 | IQR (Q1~Q3) | 평균 | p95 | 최소 | 최대 | 이상 응답 |",
          "|---|---|---|---|---|---|---|---|---|"]
    for k in names:
        s = total[k]
        md.append("| %s | %d | **%.3f** | %.3f~%.3f | %.3f | %.3f | %.3f | %.3f | %d |"
                  % (k, s["n"], s["median"], s["q1"], s["q3"], s["mean"], s["p95"], s["min"], s["max"],
                     anomalies[k]))
    md += ["", "## 라운드별 중앙값 (ms)", "",
           "| 라운드 | " + " | ".join(names) + " | 로그 쓰기 비용<br>(③로그O−③로그X) | 나머지 차이<br>(③로그X−①) | 로그 새 줄 |",
           "|---|" + "---|" * (len(names) + 3)]
    for i, m in enumerate(per_round):
        md.append("| %d | %s | %.3f | %.3f | %d / %d |"
                  % (m["round"], " | ".join("%.3f" % m[k] for k in names), log_cost[i], rest[i],
                     log_check[i]["log_lines"], log_check[i]["expected"]))
    md.append("| 라운드 간 흔들림 | %s | | | |" % " | ".join("%.3f" % swing[k] for k in names))
    md += ["", "## 판정", "",
           "| 항목 | 기대 (실행 전) | 실제 | 결과 |", "|---|---|---|---|",
           "| E1 모든 라운드에서 ③로그O > ③로그X | 예 | %s (라운드별 %s ms) | %s |"
           % ("예" if e1 else "아니요", ", ".join("%.3f" % d for d in log_cost), ok(e1)),
           "| E2 ③로그X−① 전체 중앙값 차이 | < %.1f ms | %.3f ms | %s |" % (E2_LIMIT_MS, overall_rest, ok(e2)),
           "| E3 이상 응답 0, 로그 줄 수 = 로그O 공격 수 | 예 | 이상 %d, 로그 %s | %s |"
           % (sum(anomalies.values()),
              ", ".join("%d/%d" % (c["log_lines"], c["expected"]) for c in log_check), ok(e3)),
           "| (참고) ③로그O−① 전체 중앙값 차이 (실험 1과 같은 비교) | - | %.3f ms | - |" % overall_with,
           "| (참고) ③로그O−③로그X 전체 중앙값 차이 | - | %.3f ms | - |" % overall_log]
    (RESULT_DIR / (stem + ".md")).write_text("\n".join(md) + "\n", encoding="utf-8")
    (RESULT_DIR / (stem + ".json")).write_text(json.dumps(
        {"conditions": cond, "repeat": repeat, "summary": total, "per_round_median": per_round,
         "anomalies": anomalies, "log_check": log_check, "log_cost": log_cost,
         "rest_3nolog_minus_1": rest, "with_log_3_minus_1": with_log, "round_swing": swing,
         "overall_rest": overall_rest, "overall_with_log": overall_with, "overall_log_cost": overall_log,
         "E1": e1, "E2": e2, "E3": e3, "samples_ms": samples},
        ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print("결과 저장: results/%s.md, .json" % stem)


if __name__ == "__main__":
    sys.exit(main())

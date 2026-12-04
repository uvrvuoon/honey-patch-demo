# -*- coding: utf-8 -*-
"""log_cost.py 전용: 공격 로그 파일 쓰기만 끈 서버 ③.

servers/honeypatch_server.py 코드는 건드리지 않고, 실행할 때만 _event()를 바꿔
logs/honeypatch.log 에 쓰는 부분만 뺀다. 판정(check_path), 공격자 기억(sticky),
가짜 파일 응답, stderr 판정 로그는 원래 서버 ③과 같다.

    python experiments/_honeypatch_nolog.py --port 9013
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "servers"))
import honeypatch_server as hp  # noqa: E402
from common import run          # noqa: E402


def _event_without_file(self, ip, name, event):
    self._defense_log(event.upper(), name, ip)   # 파일 쓰기만 생략


hp.HoneypatchHandler._event = _event_without_file

if __name__ == "__main__":
    run(hp.HoneypatchHandler, 9013)
